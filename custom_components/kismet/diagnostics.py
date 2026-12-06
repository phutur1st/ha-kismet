"""Diagnostics for Kismet (API key redacted)."""

from __future__ import annotations

from typing import Any

from homeassistant.components.diagnostics import async_redact_data
from homeassistant.const import CONF_API_KEY
from homeassistant.core import HomeAssistant

from . import KismetConfigEntry
from .const import CONF_ADMIN_KEY
from .led import CONF_LED_TOKEN

TO_REDACT = {CONF_API_KEY, CONF_ADMIN_KEY, CONF_LED_TOKEN}

STATUS_KEYS = (
    "kismet.system.version",
    "kismet.system.git",
    "kismet.system.build_time",
    "kismet.system.server_name",
    "kismet.system.devices.count",
    "kismet.system.timestamp.sec",
    "kismet.system.timestamp.start_sec",
    "kismet.system.memory.rss",
)


def _strip_rrd(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: _strip_rrd(v)
            for k, v in value.items()
            if not k.endswith("_rrd") and not k.startswith("kismet.common.rrd.")
        }
    if isinstance(value, list):
        return [_strip_rrd(v) for v in value]
    return value


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: KismetConfigEntry
) -> dict[str, Any]:
    """Return diagnostics for a config entry."""
    runtime = entry.runtime_data
    data = runtime.coordinator.data
    hub = runtime.hub
    stream = runtime.stream
    return {
        "entry": {
            "data": async_redact_data(dict(entry.data), TO_REDACT),
            "options": dict(entry.options),
        },
        "status": {k: data.status.get(k) for k in STATUS_KEYS} if data else None,
        "hosts": (
            {
                key: {
                    "label": h.label,
                    "ip": h.ip,
                    "sources": h.source_uuids,
                    "hardware": h.hardware,
                }
                for key, h in data.hosts.items()
            }
            if data
            else None
        ),
        "sources": [_strip_rrd(s.raw) for s in data.sources.values()] if data else None,
        "packets_per_minute": data.packets_per_minute if data else None,
        "eventbus": {
            "connected": stream.connected,
            "connect_count": stream.connect_count,
            "last_error": stream.last_error,
            "auth_failed": stream.auth_failed,
        },
        "alerts": {
            "total": hub.total,
            "rate_last_hour": hub.alert_rate(),
            "last": hub.last_alert.as_event_data() if hub.last_alert else None,
            "active": {name: hub.is_active(name) for name in hub.groups},
            "known_headers": runtime.alert_headers,
        },
        "led_rings": {
            sub_id: {
                "data": async_redact_data(dict(entry.subentries[sub_id].data), TO_REDACT),
                **ring.diagnostics(),
            }
            for sub_id, ring in runtime.leds.items()
            if sub_id in entry.subentries
        },
        "jamming_detectors": {
            sub_id: {
                "data": async_redact_data(dict(entry.subentries[sub_id].data), TO_REDACT),
                **detector.diagnostics(),
            }
            for sub_id, detector in runtime.detectors.items()
            if sub_id in entry.subentries
        },
        "control": (
            {
                "locks": {u: lock.as_dict() for u, lock in runtime.control.locks.items()},
                "last_capture": runtime.control.last_capture,
                "follow": runtime.control.follow,
                "followers": runtime.control.followers,
            }
            if runtime.control
            else None
        ),
    }
