"""Polling coordinator for Kismet status and datasources."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import timedelta
import logging
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util import dt as dt_util, slugify

from .api import KismetAuthError, KismetClient, KismetError
from .const import (
    CONF_EXPECTED_SOURCES,
    CONF_SOURCE_GRACE,
    DEFAULT_SCAN_INTERVAL,
    DEFAULT_SOURCE_GRACE,
    DOMAIN,
)
from .models import Datasource, SensorHost, group_sources

_LOGGER = logging.getLogger(__name__)


@dataclass(slots=True)
class KismetData:
    """One poll's worth of data."""

    status: dict[str, Any]
    sources: dict[str, Datasource]
    hosts: dict[str, SensorHost]
    host_of: dict[str, str | None]
    packets_per_minute: dict[str, float | None] = field(default_factory=dict)

    def source_by_name(self, name: str) -> Datasource | None:
        """Find a datasource by its name."""
        return next((s for s in self.sources.values() if s.name == name), None)


def issue_id_for(entry_id: str, name: str) -> str:
    """Repairs issue id for a down source."""
    return f"source_down_{entry_id}_{slugify(name)}"


class KismetCoordinator(DataUpdateCoordinator[KismetData]):
    """Polls /system/status.json and /datasource/all_sources.json."""

    config_entry: ConfigEntry

    def __init__(
        self,
        hass: HomeAssistant,
        entry: ConfigEntry,
        client: KismetClient,
        scan_interval: int = DEFAULT_SCAN_INTERVAL,
    ) -> None:
        super().__init__(
            hass,
            _LOGGER,
            config_entry=entry,
            name=f"{DOMAIN} {client.url}",
            update_interval=timedelta(seconds=scan_interval),
        )
        self.client = client
        self._known_hosts: dict[str, str] = {}
        self._prev_packets: dict[str, tuple[float, int]] = {}
        self._down_since: dict[str, float] = {}
        self._open_issues: set[str] = set()

    @property
    def expected_sources(self) -> list[str]:
        """Expected source names from the options."""
        return list(self.config_entry.options.get(CONF_EXPECTED_SOURCES, []))

    async def _async_update_data(self) -> KismetData:
        try:
            status, raw_sources = await asyncio.gather(
                self.client.get_status(), self.client.get_sources()
            )
        except KismetAuthError as err:
            raise ConfigEntryAuthFailed(str(err)) from err
        except KismetError as err:
            raise UpdateFailed(f"Error talking to Kismet: {err}") from err

        sources: dict[str, Datasource] = {}
        for raw in raw_sources:
            if not isinstance(raw, dict):
                continue
            src = Datasource.from_json(raw)
            if src.uuid:
                sources[src.uuid] = src

        hosts, host_of = group_sources(sources, self._known_hosts)
        data = KismetData(
            status=status,
            sources=sources,
            hosts=hosts,
            host_of=host_of,
            packets_per_minute=self._packet_rates(sources),
        )
        self._check_expected(data)
        return data

    def _packet_rates(self, sources: dict[str, Datasource]) -> dict[str, float | None]:
        now = dt_util.utcnow().timestamp()
        rates: dict[str, float | None] = {}
        for uuid, src in sources.items():
            prev = self._prev_packets.get(uuid)
            self._prev_packets[uuid] = (now, src.num_packets)
            if src.packets_per_minute_rrd is not None:
                rates[uuid] = float(src.packets_per_minute_rrd)
            elif prev is not None and now > prev[0] and src.num_packets >= prev[1]:
                rates[uuid] = round((src.num_packets - prev[1]) / (now - prev[0]) * 60, 1)
            else:
                rates[uuid] = 0.0 if not src.is_up else None
        return rates

    def _check_expected(self, data: KismetData) -> None:
        """Create or clear Repairs issues for expected sources that are down."""
        grace = float(self.config_entry.options.get(CONF_SOURCE_GRACE, DEFAULT_SOURCE_GRACE))
        now = dt_util.utcnow().timestamp()
        entry_id = self.config_entry.entry_id
        wanted: set[str] = set()

        for name in self.expected_sources:
            issue_id = issue_id_for(entry_id, name)
            wanted.add(issue_id)
            src = data.source_by_name(name)
            if src is not None and src.is_up:
                self._down_since.pop(name, None)
                if issue_id in self._open_issues:
                    ir.async_delete_issue(self.hass, DOMAIN, issue_id)
                    self._open_issues.discard(issue_id)
                continue

            since = self._down_since.setdefault(name, now)
            if now - since < grace or issue_id in self._open_issues:
                continue
            if src is None:
                reason = "not connected to the server"
            elif src.paused:
                reason = "paused"
            else:
                reason = src.error_reason or "not running"
            ir.async_create_issue(
                self.hass,
                DOMAIN,
                issue_id,
                is_fixable=False,
                is_persistent=False,
                severity=ir.IssueSeverity.WARNING,
                translation_key="source_down",
                translation_placeholders={"name": name, "reason": reason},
            )
            self._open_issues.add(issue_id)

        for issue_id in self._open_issues - wanted:
            ir.async_delete_issue(self.hass, DOMAIN, issue_id)
        self._open_issues &= wanted
        for name in list(self._down_since):
            if name not in self.expected_sources:
                del self._down_since[name]


def clear_source_issues(hass: HomeAssistant, entry_id: str) -> None:
    """Delete all source_down issues of this entry (re-raised after the grace period)."""
    registry = ir.async_get(hass)
    prefix = f"source_down_{entry_id}_"
    for domain, issue_id in list(registry.issues):
        if domain == DOMAIN and issue_id.startswith(prefix):
            ir.async_delete_issue(hass, DOMAIN, issue_id)
