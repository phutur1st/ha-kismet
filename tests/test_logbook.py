"""Logbook descriptions and the shared context behind "What happened"."""

from __future__ import annotations

from homeassistant.components.logbook import LOGBOOK_ENTRY_MESSAGE, LOGBOOK_ENTRY_NAME
from homeassistant.core import HomeAssistant
from pytest_homeassistant_custom_component.common import (
    MockConfigEntry,
    async_capture_events,
)

from custom_components.kismet.logbook import (
    async_describe_events,
    describe_alert,
    describe_incident,
)

from .conftest import FakeKismet
from .test_alerts import alert_frame, push
from .test_init import eid, setup

ATTACKER = "10:2C:B1:F5:F6:64"


def test_alert_description() -> None:
    described = describe_alert(
        {
            "header": "BCASTDISCON",
            "severity": "medium",
            "text": "IEEE80211 Access Point BSSID 10:2C:B1:F5:F6:64 broadcast deauthentication.",
            "transmitter_mac": ATTACKER,
            "dest_mac": "FF:FF:FF:FF:FF:FF",
            "channel": "36",
            "location": "Server Room",
            "own_network": True,
        }
    )
    assert described[LOGBOOK_ENTRY_NAME] == f"BCASTDISCON medium · {ATTACKER} · Server Room"
    message = described[LOGBOOK_ENTRY_MESSAGE]
    assert message.startswith("IEEE80211 Access Point")
    assert f"Transmitter {ATTACKER}." in message
    assert "Target FF:FF:FF:FF:FF:FF." in message
    assert "Channel 36." in message
    assert "Nearest zone: Server Room." in message
    assert "Involves your network." in message


def test_alert_description_without_location_or_severity() -> None:
    described = describe_alert({"header": "APSPOOF", "location": "unknown"})
    assert described[LOGBOOK_ENTRY_NAME] == "APSPOOF"
    assert described[LOGBOOK_ENTRY_MESSAGE] == ""


def test_incident_description() -> None:
    described = describe_incident(
        {
            "phase": "escalated",
            "transmitter": ATTACKER,
            "transmitters": [ATTACKER, "02:00:00:00:00:AA"],
            "types": ["DEAUTHFLOOD", "BCASTDISCON"],
            "count": 7,
            "severity": "high",
            "targets": ["02:00:00:00:00:C1"],
            "channels": ["36", "11"],
            "location": "between Server Room and Bedroom",
            "own_network": True,
            "escalation": "severity",
            "capture_label": "cap-1",
            "last_text": "Deauth flood.",
        }
    )
    assert described[LOGBOOK_ENTRY_NAME] == (
        f"Escalated · DEAUTHFLOOD, BCASTDISCON ×7 · {ATTACKER}, 02:00:00:00:00:AA"
        " · between Server Room and Bedroom"
    )
    message = described[LOGBOOK_ENTRY_MESSAGE]
    assert message.startswith("7 alerts (DEAUTHFLOOD, BCASTDISCON), up to high.")
    assert "Targets: 02:00:00:00:00:C1." in message
    assert "Channels: 36, 11." in message
    assert "Escalated: severity rose." in message
    assert "Capture: cap-1." in message
    assert message.endswith("Last alert: Deauth flood.")


def test_incident_lists_at_most_four_macs() -> None:
    macs = [f"02:00:00:00:00:0{i}" for i in range(6)]
    name = describe_incident({"phase": "opened", "transmitters": macs})[LOGBOOK_ENTRY_NAME]
    assert name.endswith("02:00:00:00:00:03 +2 more")


def test_describers_are_registered(hass: HomeAssistant) -> None:
    seen: dict[str, str] = {}
    async_describe_events(hass, lambda domain, event, _fn: seen.__setitem__(event, domain))
    assert seen == {"kismet_alert": "kismet", "kismet_incident": "kismet"}


async def test_entities_share_the_bus_event_context(
    hass: HomeAssistant, kismet: FakeKismet, config_entry: MockConfigEntry
) -> None:
    """The event entity's state is written in the bus event's context (the cause)."""
    await setup(hass, config_entry)
    alerts = async_capture_events(hass, "kismet_alert")
    incidents = async_capture_events(hass, "kismet_incident")
    await push(hass, kismet, alert_frame("DEAUTHFLOOD", severity=15, transmitter_mac=ATTACKER))

    alert_state = hass.states.get(eid(hass, "event", f"{config_entry.entry_id}:server:alert"))
    incident_state = hass.states.get(
        eid(hass, "event", f"{config_entry.entry_id}:server:incident")
    )
    assert alert_state.context.id == alerts[-1].context.id
    assert incident_state.context.id == incidents[-1].context.id
    assert alerts[-1].context.id != incidents[-1].context.id
