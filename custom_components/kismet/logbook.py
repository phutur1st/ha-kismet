"""Describe Kismet alerts and incidents for the logbook.

HA's Activity details dialog draws "What happened" from the logbook context: the first
event in the same context, when its type is described here. The bus events and the event
entities share one context (alerts.py), so each alert and incident activity shows its
summary there. The name is the one-line summary the dialog shows (it gets cut with "…"
when the dialog is narrow, so the important part comes first); the message carries the
details and shows on the event's own row in the Activity panel.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from homeassistant.core import Event, HomeAssistant, callback

from .const import DOMAIN, EVENT_KISMET_ALERT, EVENT_KISMET_INCIDENT

# homeassistant.components.logbook's LOGBOOK_ENTRY_NAME / _MESSAGE, written out so this
# platform doesn't import the logbook integration.
LOGBOOK_ENTRY_NAME = "name"
LOGBOOK_ENTRY_MESSAGE = "message"
SEP = " · "
MAX_LISTED = 4


def _location(data: dict[str, Any]) -> str | None:
    label = data.get("location")
    return label if label and label != "unknown" else None


def _macs(values: list[str] | None, single: str | None = None) -> str | None:
    macs = [m for m in (values or []) if m] or ([single] if single else [])
    if not macs:
        return None
    if len(macs) <= MAX_LISTED:
        return ", ".join(macs)
    return f"{', '.join(macs[:MAX_LISTED])} +{len(macs) - MAX_LISTED} more"


def _join(*parts: str | None) -> str:
    return SEP.join(p for p in parts if p)


def describe_alert(data: dict[str, Any]) -> dict[str, str]:
    """Logbook name and message for a ``kismet_alert`` event."""
    header = str(data.get("header") or "Alert")
    severity = data.get("severity")
    transmitter = data.get("transmitter_mac")
    name = _join(
        f"{header} {severity}" if severity else header,
        transmitter,
        _location(data),
    )
    details: list[str] = []
    if text := data.get("text"):
        details.append(str(text).strip().rstrip(".") + ".")
    if transmitter:
        details.append(f"Transmitter {transmitter}.")
    targets = [
        m for m in (data.get("dest_mac"), data.get("other_mac")) if m and m != transmitter
    ]
    if targets:
        details.append(f"Target {', '.join(dict.fromkeys(targets))}.")
    if channel := data.get("channel"):
        details.append(f"Channel {channel}.")
    if location := _location(data):
        details.append(f"Nearest zone: {location}.")
    if data.get("own_network"):
        details.append("Involves your network.")
    if data.get("backfilled"):
        details.append("Recovered after a reconnect.")
    return {LOGBOOK_ENTRY_NAME: name, LOGBOOK_ENTRY_MESSAGE: " ".join(details)}


def describe_incident(data: dict[str, Any]) -> dict[str, str]:
    """Logbook name and message for a ``kismet_incident`` event."""
    phase = str(data.get("phase") or "incident").capitalize()
    types = [str(t) for t in data.get("types") or []]
    count = data.get("count")
    transmitters = _macs(data.get("transmitters"), data.get("transmitter"))
    kinds = ", ".join(types) if types else None
    if kinds and count:
        kinds = f"{kinds} ×{count}"
    name = _join(phase, kinds, transmitters, _location(data))

    details: list[str] = []
    severity = data.get("severity")
    if types:
        details.append(
            f"{count or len(types)} alert{'' if count == 1 else 's'}"
            f" ({', '.join(types)})"
            + (f", up to {severity}" if severity else "")
            + "."
        )
    if transmitters:
        details.append(f"Transmitters: {transmitters}.")
    if targets := _macs(data.get("targets")):
        details.append(f"Targets: {targets}.")
    if channels := data.get("channels"):
        details.append(f"Channels: {', '.join(str(c) for c in channels)}.")
    if location := _location(data):
        details.append(f"Nearest zone: {location}.")
    if data.get("own_network"):
        details.append("Involves your network.")
    if escalation := data.get("escalation"):
        reason = {"severity": "severity rose", "own_network": "now involves your network"}
        details.append(f"Escalated: {reason.get(escalation, escalation)}.")
    if label := data.get("capture_label"):
        details.append(f"Capture: {label}.")
    if last := data.get("last_text"):
        details.append(f"Last alert: {str(last).strip()}")
    return {LOGBOOK_ENTRY_NAME: name, LOGBOOK_ENTRY_MESSAGE: " ".join(details)}


@callback
def async_describe_events(
    hass: HomeAssistant,
    async_describe_event: Callable[[str, str, Callable[[Event], dict[str, str]]], None],
) -> None:
    """Describe Kismet events for the logbook."""

    @callback
    def _alert(event: Event) -> dict[str, str]:
        return describe_alert(event.data)

    @callback
    def _incident(event: Event) -> dict[str, str]:
        return describe_incident(event.data)

    async_describe_event(DOMAIN, EVENT_KISMET_ALERT, _alert)
    async_describe_event(DOMAIN, EVENT_KISMET_INCIDENT, _incident)
