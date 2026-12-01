"""Alert fan-out: bus event, event entity, active sensors and alert rate."""

from __future__ import annotations

from bisect import bisect_left, insort
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
import logging

from homeassistant.core import CALLBACK_TYPE, HomeAssistant, callback
from homeassistant.helpers.event import async_call_later
from homeassistant.util import dt as dt_util

from .const import (
    ACTIVE_ANY,
    ACTIVE_GROUPS,
    ALERT_RATE_WINDOW,
    EVENT_KISMET_ALERT,
    SEVERITY_LEVELS,
)
from .models import KismetAlert

_LOGGER = logging.getLogger(__name__)

DEDUP_SIZE = 512

type AlertListener = Callable[[KismetAlert | None, dict | None], None]


@dataclass(slots=True)
class ActiveState:
    """State of one "active" group."""

    until: float = 0.0
    hits: list[float] = field(default_factory=list)
    last: KismetAlert | None = None
    cancel: CALLBACK_TYPE | None = None


class AlertHub:
    """Receives alerts from the eventbus and fans them out."""

    def __init__(
        self,
        hass: HomeAssistant,
        entry_id: str,
        *,
        window: float,
        min_severity: str,
    ) -> None:
        self.hass = hass
        self.entry_id = entry_id
        self.window = float(window)
        self.min_level = SEVERITY_LEVELS.get(min_severity, 10)
        self._listeners: list[AlertListener] = []
        self._seen: set[tuple] = set()
        self._seen_order: deque[tuple] = deque()
        self._rate: list[float] = []
        self.total = 0
        self.last_alert: KismetAlert | None = None
        self.groups: dict[str, ActiveState] = {
            name: ActiveState() for name in (*ACTIVE_GROUPS, ACTIVE_ANY)
        }

    @callback
    def async_add_listener(self, listener: AlertListener) -> CALLBACK_TYPE:
        """Listen for alerts (alert, payload) and state refreshes (None, None)."""
        self._listeners.append(listener)

        @callback
        def _remove() -> None:
            self._listeners.remove(listener)

        return _remove

    def _notify(self, alert: KismetAlert | None, payload: dict | None) -> None:
        for listener in list(self._listeners):
            try:
                listener(alert, payload)
            except Exception:  # noqa: BLE001 - one bad listener must not stop the rest
                _LOGGER.exception("Error in Kismet alert listener")

    def _remember(self, key: tuple) -> bool:
        """Return False if the alert was already seen."""
        if key in self._seen:
            return False
        self._seen.add(key)
        self._seen_order.append(key)
        if len(self._seen_order) > DEDUP_SIZE:
            self._seen.discard(self._seen_order.popleft())
        return True

    def _groups_for(self, alert: KismetAlert) -> list[str]:
        names = [g for g, headers in ACTIVE_GROUPS.items() if alert.header in headers]
        if alert.severity_level >= self.min_level:
            names.append(ACTIVE_ANY)
        return names

    @callback
    def async_process(self, alert: KismetAlert, *, backfilled: bool = False) -> bool:
        """Handle one alert. Returns False for duplicates."""
        if not self._remember(alert.dedup_key):
            return False

        payload = alert.as_event_data(backfilled=backfilled)
        self.hass.bus.async_fire(
            EVENT_KISMET_ALERT, {"entry_id": self.entry_id, **payload}
        )
        self._record(alert)
        self._notify(alert, payload)
        return True

    @callback
    def async_seed(self, alerts: list[KismetAlert]) -> int:
        """Load recent history at startup without firing events.

        Restores the alert rate and any still-open active windows after a restart or
        reload, and marks the alerts as seen so a later backfill skips them.
        """
        seeded = 0
        for alert in sorted(alerts, key=lambda a: a.timestamp):
            if self._remember(alert.dedup_key):
                self._record(alert)
                seeded += 1
        if seeded:
            self._notify(None, None)
        return seeded

    def _record(self, alert: KismetAlert) -> None:
        """Update counters, rate and active windows for a new alert."""
        now = dt_util.utcnow().timestamp()
        self.total += 1
        if self.last_alert is None or alert.timestamp >= self.last_alert.timestamp:
            self.last_alert = alert
        # Rate counts by alert time so a backfilled burst lands where it happened.
        insort(self._rate, min(alert.timestamp, now) if alert.timestamp else now)

        # Active window starts at the alert time, so old backfilled alerts may not
        # switch anything on.
        start = min(alert.timestamp, now) if alert.timestamp else now
        until = start + self.window
        for name in self._groups_for(alert):
            state = self.groups[name]
            insort(state.hits, start)
            state.last = alert
            if until > state.until:
                state.until = until
                self._schedule_clear(name, until - now)

    def _schedule_clear(self, name: str, delay: float) -> None:
        state = self.groups[name]
        if state.cancel is not None:
            state.cancel()
            state.cancel = None
        if delay <= 0:
            return

        @callback
        def _clear(_now) -> None:
            state.cancel = None
            self._notify(None, None)

        state.cancel = async_call_later(self.hass, delay, _clear)

    def is_active(self, name: str) -> bool:
        """Whether the group had a matching alert within the window."""
        return dt_util.utcnow().timestamp() < self.groups[name].until

    def window_count(self, name: str) -> int:
        """Matching alerts within the window."""
        state = self.groups[name]
        cutoff = dt_util.utcnow().timestamp() - self.window
        del state.hits[: bisect_left(state.hits, cutoff)]
        return len(state.hits)

    def alert_rate(self) -> int:
        """Alerts in the last hour."""
        cutoff = dt_util.utcnow().timestamp() - ALERT_RATE_WINDOW
        del self._rate[: bisect_left(self._rate, cutoff)]
        return len(self._rate)

    @callback
    def async_shutdown(self) -> None:
        """Cancel timers."""
        for state in self.groups.values():
            if state.cancel is not None:
                state.cancel()
                state.cancel = None
        self._listeners.clear()
