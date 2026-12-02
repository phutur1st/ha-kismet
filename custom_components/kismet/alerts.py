"""Alert fan-out: bus event, event entity, active sensors and alert rate."""

from __future__ import annotations

from bisect import bisect_left, insort
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
import logging
from typing import Any

from homeassistant.core import CALLBACK_TYPE, Context, HomeAssistant, callback
from homeassistant.helpers.event import async_call_later
from homeassistant.util import dt as dt_util

from .const import (
    ACTIVE_ANY,
    ACTIVE_GROUPS,
    ALERT_RATE_WINDOW,
    BROADCAST_MAC,
    DEFAULT_INCIDENT_GAP,
    EVENT_KISMET_ALERT,
    EVENT_KISMET_INCIDENT,
    EVENT_KISMET_NEIGHBOR_ALERT,
    INCIDENT_CLOSED,
    INCIDENT_ESCALATED,
    INCIDENT_OPENED,
    SEVERITY_LEVELS,
)
from .location import Location
from .models import KismetAlert, severity_text

_LOGGER = logging.getLogger(__name__)

DEDUP_SIZE = 512

MAX_TARGETS = 10
# Alerts about your own network from a new transmitter join an open own-network incident
# that was active this recently: one tool hitting several of your BSSIDs is one attack.
ATTACK_MERGE_WINDOW = 60.0

type AlertListener = Callable[[KismetAlert | None, dict | None], None]
type IncidentListener = Callable[[str, dict], None]


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=UTC).isoformat()


@dataclass(slots=True)
class Incident:
    """Alerts from one transmitter with no gap longer than the incident gap."""

    id: str
    key: str
    first: float
    last: float
    # Every grouping MAC in the incident; ``key`` is the first.
    transmitters: list[str] = field(default_factory=list)
    count: int = 0
    types: list[str] = field(default_factory=list)
    severity_level: int = 0
    targets: list[str] = field(default_factory=list)
    channels: list[str] = field(default_factory=list)
    own_network: bool = False
    location: Location | None = None
    last_text: str = ""
    # Why the latest "escalated" fired: "severity" or "own_network".
    escalation: str | None = None
    # Label of the packet capture taken for this incident, if any.
    capture_label: str | None = None
    cancel: CALLBACK_TYPE | None = None

    @property
    def severity(self) -> str:
        """Highest severity so far, as text."""
        return severity_text(self.severity_level)

    def add(self, alert: KismetAlert) -> str | None:
        """Merge an alert. Returns the reason to escalate, if any.

        ``severity`` when the highest severity rose, ``own_network`` when the incident
        first involves one of your BSSIDs.
        """
        self.count += 1
        if alert.timestamp:
            self.first = min(self.first, alert.timestamp)
            self.last = max(self.last, alert.timestamp)
        if alert.header not in self.types:
            self.types.append(alert.header)
        for mac in (alert.dest_mac, alert.other_mac):
            if (
                mac
                and mac != BROADCAST_MAC
                and mac != self.key
                and mac not in self.transmitters
                and mac not in self.targets
                and len(self.targets) < MAX_TARGETS
            ):
                self.targets.append(mac)
        if alert.channel and alert.channel not in self.channels:
            self.channels.append(alert.channel)
        became_own = alert.own_network and not self.own_network
        self.own_network = self.own_network or alert.own_network
        if alert.location is not None:
            self.location = alert.location
        self.last_text = alert.text
        rose = alert.severity_level > self.severity_level
        self.severity_level = max(self.severity_level, alert.severity_level)
        if rose:
            self.escalation = "severity"
        elif became_own:
            self.escalation = "own_network"
        else:
            return None
        return self.escalation

    def as_event_data(self) -> dict[str, Any]:
        """Summary for the bus event, event entity and open-incidents sensor."""
        loc = self.location
        return {
            "incident_id": self.id,
            "transmitter": self.key,
            "transmitters": list(self.transmitters),
            "types": list(self.types),
            "count": self.count,
            "first": _iso(self.first),
            "last": _iso(self.last),
            "severity": self.severity,
            "severity_level": self.severity_level,
            "targets": list(self.targets),
            "channels": list(self.channels),
            "own_network": self.own_network,
            "escalation": self.escalation,
            "capture_label": self.capture_label,
            "location": loc.label if loc else None,
            "location_margin_db": loc.margin_db if loc else None,
            "signals": dict(loc.signals) if loc else None,
            "last_text": self.last_text,
        }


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
        own_bssids: Iterable[str] = (),
        own_only_alerts: Iterable[str] = (),
        incident_gap: float = DEFAULT_INCIDENT_GAP,
    ) -> None:
        self.hass = hass
        self.entry_id = entry_id
        self.window = float(window)
        self.min_level = SEVERITY_LEVELS.get(min_severity, 10)
        self.own_bssids = frozenset(m.upper() for m in own_bssids)
        self.own_only_alerts = frozenset(h.upper() for h in own_only_alerts)
        self.incident_gap = float(incident_gap)
        self._listeners: list[AlertListener] = []
        # Context of the bus event being handled; event entities reuse it.
        self.context: Context | None = None
        self._incident_listeners: list[IncidentListener] = []
        self._seen: set[tuple] = set()
        self._seen_order: deque[tuple] = deque()
        self._rate: list[float] = []
        self._neighbor_rate: list[float] = []
        # Open incidents by id, and the incident each grouping MAC belongs to.
        self.incidents: dict[str, Incident] = {}
        self._by_mac: dict[str, Incident] = {}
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

    @callback
    def async_add_incident_listener(self, listener: IncidentListener) -> CALLBACK_TYPE:
        """Listen for incident phases (phase, payload)."""
        self._incident_listeners.append(listener)

        @callback
        def _remove() -> None:
            self._incident_listeners.remove(listener)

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

    def classify(self, alert: KismetAlert) -> KismetAlert:
        """Mark alerts about your own network, and neighbor noise.

        Off until own BSSIDs are set: without them nothing counts as a neighbor.
        """
        own = bool(alert.macs & self.own_bssids)
        neighbor = (
            bool(self.own_bssids) and alert.header in self.own_only_alerts and not own
        )
        if own == alert.own_network and neighbor == alert.neighbor:
            return alert
        return replace(alert, own_network=own, neighbor=neighbor)

    @callback
    def async_process(self, alert: KismetAlert, *, backfilled: bool = False) -> bool:
        """Handle one alert. Returns False for duplicates."""
        if not self._remember(alert.dedup_key):
            return False

        alert = self.classify(alert)
        phase: str | None = None
        incident: Incident | None = None
        if not alert.neighbor:
            incident, phase = self._track_incident(alert)
            alert = replace(alert, incident_id=incident.id)

        payload = alert.as_event_data(backfilled=backfilled)
        # The bus event and the event entity share one context, so the logbook can
        # show the described bus event as the cause of the entity's activity.
        self.context = Context()
        self.hass.bus.async_fire(
            EVENT_KISMET_NEIGHBOR_ALERT if alert.neighbor else EVENT_KISMET_ALERT,
            {"entry_id": self.entry_id, **payload},
            context=self.context,
        )
        self._record(alert)
        self._notify(alert, payload)
        if incident is not None:
            if phase is not None:
                self._fire_incident(phase, incident, backfilled=backfilled)
            # After the phase event, so an old backfilled incident opens, then closes.
            self._schedule_close(incident)
        return True

    def _incident_key(self, alert: KismetAlert) -> str:
        return alert.device_mac or f"header:{alert.header}"

    def _track_incident(self, alert: KismetAlert) -> tuple[Incident, str | None]:
        """Add the alert to its incident. Returns the incident and the phase to fire."""
        key = self._incident_key(alert)
        ts = alert.timestamp or dt_util.utcnow().timestamp()
        incident = self._by_mac.get(key)
        if incident is not None and ts - incident.last > self.incident_gap:
            # A late alert after a quiet gap: the old incident is over.
            self._close(incident)
            incident = None
        if incident is None and alert.own_network:
            incident = self._attack_for(ts)
            if incident is not None:
                incident.transmitters.append(key)
                self._by_mac[key] = incident
        if incident is None:
            short = key.replace(":", "").lower()[-12:]
            incident = Incident(
                id=f"{short}-{int(ts)}", key=key, first=ts, last=ts, transmitters=[key]
            )
            self.incidents[incident.id] = incident
            self._by_mac[key] = incident
            incident.add(alert)
            incident.escalation = None  # the first alert opens, it doesn't escalate
            return incident, INCIDENT_OPENED
        reason = incident.add(alert)
        return incident, INCIDENT_ESCALATED if reason else None

    def _attack_for(self, ts: float) -> Incident | None:
        """The open own-network incident active within the merge window, if any."""
        candidates = [
            i
            for i in self.incidents.values()
            if i.own_network and abs(ts - i.last) <= ATTACK_MERGE_WINDOW
        ]
        return max(candidates, key=lambda i: i.last, default=None)

    def _fire_incident(
        self, phase: str, incident: Incident, *, backfilled: bool = False
    ) -> None:
        payload = {"phase": phase, **incident.as_event_data(), "backfilled": backfilled}
        self.context = Context()
        self.hass.bus.async_fire(
            EVENT_KISMET_INCIDENT, {"entry_id": self.entry_id, **payload}, context=self.context
        )
        for listener in list(self._incident_listeners):
            try:
                listener(phase, payload)
            except Exception:  # noqa: BLE001 - one bad listener must not stop the rest
                _LOGGER.exception("Error in Kismet incident listener")

    def _schedule_close(self, incident: Incident) -> None:
        if incident.cancel is not None:
            incident.cancel()
            incident.cancel = None
        delay = incident.last + self.incident_gap - dt_util.utcnow().timestamp()
        if delay <= 0:
            self._close(incident)
            return

        @callback
        def _expire(_now) -> None:
            incident.cancel = None
            self._close(incident)

        incident.cancel = async_call_later(self.hass, delay, _expire)

    def _close(self, incident: Incident, *, fire: bool = True) -> None:
        if incident.cancel is not None:
            incident.cancel()
            incident.cancel = None
        if self.incidents.get(incident.id) is not incident:
            return
        del self.incidents[incident.id]
        for mac in incident.transmitters:
            if self._by_mac.get(mac) is incident:
                del self._by_mac[mac]
        if fire:
            self._fire_incident(INCIDENT_CLOSED, incident)

    @callback
    def async_seed(self, alerts: list[KismetAlert]) -> int:
        """Load recent history at startup without firing events.

        Restores the alert rate and any still-open active windows after a restart or
        reload, and marks the alerts as seen so a later backfill skips them.
        """
        seeded = 0
        for alert in sorted(alerts, key=lambda a: a.timestamp):
            if self._remember(alert.dedup_key):
                alert = self.classify(alert)
                if not alert.neighbor:
                    incident, _ = self._track_incident(alert)
                    alert = replace(alert, incident_id=incident.id)
                self._record(alert)
                seeded += 1
        # Incidents still inside their gap stay open; the rest end without an event.
        now = dt_util.utcnow().timestamp()
        for incident in list(self.incidents.values()):
            if incident.last + self.incident_gap <= now:
                self._close(incident, fire=False)
            else:
                self._schedule_close(incident)
        if seeded:
            self._notify(None, None)
        return seeded

    def _record(self, alert: KismetAlert) -> None:
        """Update counters, rate and active windows for a new alert."""
        now = dt_util.utcnow().timestamp()
        self.total += 1
        if alert.neighbor:
            insort(self._neighbor_rate, min(alert.timestamp, now) if alert.timestamp else now)
            return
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
        """Alerts in the last hour, neighbor alerts excluded."""
        cutoff = dt_util.utcnow().timestamp() - ALERT_RATE_WINDOW
        del self._rate[: bisect_left(self._rate, cutoff)]
        return len(self._rate)

    def neighbor_rate(self) -> int:
        """Neighbor alerts in the last hour."""
        cutoff = dt_util.utcnow().timestamp() - ALERT_RATE_WINDOW
        del self._neighbor_rate[: bisect_left(self._neighbor_rate, cutoff)]
        return len(self._neighbor_rate)

    @callback
    def set_capture_label(self, incident_id: str, label: str) -> None:
        """Record a capture on an open incident; later phase events carry it."""
        for incident in self.incidents.values():
            if incident.id == incident_id:
                incident.capture_label = label
                self._notify(None, None)
                return

    def open_incidents(self) -> list[Incident]:
        """Open incidents, newest activity first."""
        return sorted(self.incidents.values(), key=lambda i: i.last, reverse=True)

    @callback
    def async_shutdown(self) -> None:
        """Cancel timers."""
        for state in self.groups.values():
            if state.cancel is not None:
                state.cancel()
                state.cancel = None
        for incident in self.incidents.values():
            if incident.cancel is not None:
                incident.cancel()
                incident.cancel = None
        self._listeners.clear()
        self._incident_listeners.clear()
