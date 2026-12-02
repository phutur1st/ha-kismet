"""Neighbor filter, incidents and location on live alerts."""

from __future__ import annotations

import asyncio
from datetime import timedelta

from freezegun.api import FrozenDateTimeFactory
from homeassistant.const import STATE_OFF
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from pytest_homeassistant_custom_component.common import (
    MockConfigEntry,
    async_capture_events,
    async_fire_time_changed,
)

from custom_components.kismet.const import (
    CONF_INCIDENT_GAP,
    CONF_LOCATION_MARGIN,
    CONF_OWN_BSSIDS,
    CONF_OWN_ONLY_ALERTS,
    CONF_SENSOR_ZONES,
    DOMAIN,
)

from .conftest import ALERT_TS, TEST_KEY, TEST_URL, FakeKismet
from .test_alerts import alert_frame, push
from .test_init import eid, setup
from .test_location import FHD2_5, U6L_5, seen

OWN = "02:00:00:00:00:01"
NEIGHBOR = "02:00:00:00:00:99"
ATTACKER = "02:00:00:00:00:66"


def entry_with(**options) -> MockConfigEntry:
    return MockConfigEntry(
        domain=DOMAIN,
        unique_id=TEST_URL,
        data={"url": TEST_URL, "api_key": TEST_KEY, "verify_ssl": True},
        options=options,
    )


async def tick(hass: HomeAssistant, frozen: FrozenDateTimeFactory, seconds: float) -> None:
    frozen.tick(timedelta(seconds=seconds))
    async_fire_time_changed(hass)
    await hass.async_block_till_done()


async def test_neighbor_alerts_are_flagged_not_counted(
    hass: HomeAssistant, kismet: FakeKismet, frozen: FrozenDateTimeFactory
) -> None:
    """Own-only alert types from other networks fire flagged and change nothing else."""
    entry = entry_with(**{CONF_OWN_BSSIDS: [OWN]})
    await setup(hass, entry)
    alerts = async_capture_events(hass, "kismet_alert")
    neighbors = async_capture_events(hass, "kismet_neighbor_alert")
    incidents = async_capture_events(hass, "kismet_incident")
    event_eid = eid(hass, "event", f"{entry.entry_id}:server:alert")
    before = hass.states.get(event_eid).state

    await push(hass, kismet, alert_frame(
        "BEACONRATE", severity=15, channel="0", transmitter_mac=NEIGHBOR, source_mac=NEIGHBOR
    ))
    # Neighbor alerts have their own event type, kept out of kismet_alert and the logbook.
    assert alerts == []
    assert neighbors[-1].data["neighbor"] is True
    assert neighbors[-1].data["own_network"] is False
    assert neighbors[-1].data["incident_id"] is None
    assert incidents == []
    assert kismet.device_lookups == []  # no lookup spent on noise
    assert hass.states.get(event_eid).state == before
    hub = entry.runtime_data.hub
    assert hub.alert_rate() == 0
    assert hub.neighbor_rate() == 1
    any_alert = eid(hass, "binary_sensor", f"{entry.entry_id}:server:active_any_alert")
    assert hass.states.get(any_alert).state == STATE_OFF
    rate = hass.states.get(eid(hass, "sensor", f"{entry.entry_id}:server:alert_rate"))
    assert rate.attributes["neighbor_rate"] == 1

    # The same type about our own AP counts.
    await push(hass, kismet, alert_frame(
        "CHANCHANGE", hash=2, transmitter_mac=OWN.lower(), source_mac=OWN.lower()
    ))
    assert alerts[-1].data["neighbor"] is False
    assert alerts[-1].data["own_network"] is True
    assert [e.data["phase"] for e in incidents] == ["opened"]
    assert incidents[0].data["own_network"] is True

    # Types outside the own-only list are never neighbor noise.
    await push(hass, kismet, alert_frame("APSPOOF", hash=3, transmitter_mac=NEIGHBOR))
    assert alerts[-1].data["neighbor"] is False


async def test_no_own_bssids_means_no_filter(
    hass: HomeAssistant, kismet: FakeKismet, config_entry: MockConfigEntry,
    frozen: FrozenDateTimeFactory,
) -> None:
    await setup(hass, config_entry)
    alerts = async_capture_events(hass, "kismet_alert")
    await push(hass, kismet, alert_frame("BEACONRATE", transmitter_mac=NEIGHBOR))
    assert alerts[0].data["neighbor"] is False
    assert alerts[0].data["incident_id"] is not None


async def test_incident_groups_escalates_and_closes(
    hass: HomeAssistant, kismet: FakeKismet, frozen: FrozenDateTimeFactory
) -> None:
    """One tool, three alert types: one incident."""
    entry = entry_with(**{CONF_INCIDENT_GAP: 120})
    await setup(hass, entry)
    incidents = async_capture_events(hass, "kismet_incident")
    open_eid = eid(hass, "sensor", f"{entry.entry_id}:server:open_incidents")
    inc_eid = eid(hass, "event", f"{entry.entry_id}:server:incident")

    await push(hass, kismet, alert_frame(
        "CHANCHANGE", severity=5, transmitter_mac=ATTACKER, dest_mac="FF:FF:FF:FF:FF:FF"
    ))
    await tick(hass, frozen, 30)
    await push(hass, kismet, alert_frame(
        "DEAUTHFLOOD", severity=15, hash=2, timestamp=ALERT_TS + 30,
        transmitter_mac=ATTACKER, dest_mac="02:00:00:00:00:C1", channel="11",
    ))
    await push(hass, kismet, alert_frame(
        "DOT11CSASPOOF", severity=15, hash=3, timestamp=ALERT_TS + 31,
        transmitter_mac=ATTACKER, dest_mac="02:00:00:00:00:C2",
    ))
    # Another transmitter is its own incident.
    await push(hass, kismet, alert_frame("APSPOOF", hash=4, timestamp=ALERT_TS + 32))

    assert [(e.data["phase"], e.data["transmitter"]) for e in incidents] == [
        ("opened", ATTACKER),
        ("escalated", ATTACKER),
        ("opened", "02:00:00:00:00:AA"),
    ]
    escalated = incidents[1].data
    assert escalated["severity"] == "high"
    assert escalated["types"] == ["CHANCHANGE", "DEAUTHFLOOD"]
    state = hass.states.get(open_eid)
    assert state.state == "2"
    listed = state.attributes["incidents"][1]
    assert listed["transmitter"] == ATTACKER
    assert listed["count"] == 3
    assert listed["types"] == ["CHANCHANGE", "DEAUTHFLOOD", "DOT11CSASPOOF"]
    assert listed["targets"] == ["02:00:00:00:00:C1", "02:00:00:00:00:C2"]
    assert listed["channels"] == ["6", "11"]
    assert hass.states.get(inc_eid).attributes["event_type"] == "opened"

    # Quiet for the gap: both close, the attacker's with its final summary.
    await tick(hass, frozen, 122)
    closed = [e.data for e in incidents if e.data["phase"] == "closed"]
    assert [c["transmitter"] for c in closed] == [ATTACKER, "02:00:00:00:00:AA"]
    assert closed[0]["count"] == 3
    assert hass.states.get(open_eid).state == "0"
    assert hass.states.get(inc_eid).attributes["event_type"] == "closed"

    # The same transmitter later starts a new incident.
    await push(hass, kismet, alert_frame(
        "DEAUTHFLOOD", hash=5, timestamp=ALERT_TS + 200, transmitter_mac=ATTACKER
    ))
    assert incidents[-1].data["phase"] == "opened"
    assert incidents[-1].data["incident_id"] != incidents[0].data["incident_id"]


async def test_seeded_incident_stays_open_without_events(
    hass: HomeAssistant, kismet: FakeKismet, frozen: FrozenDateTimeFactory
) -> None:
    """A restart mid-attack doesn't open (and push) the incident again."""
    kismet.backlog = [
        alert_frame("DEAUTHFLOOD", hash=40, timestamp=ALERT_TS - 60,
                    transmitter_mac=ATTACKER)["ALERT"],
        alert_frame("APSPOOF", hash=41, timestamp=ALERT_TS - 1800)["ALERT"],
    ]
    incidents = async_capture_events(hass, "kismet_incident")
    entry = entry_with()
    await setup(hass, entry)
    await asyncio.wait_for(kismet.connected.wait(), 5)
    await hass.async_block_till_done()

    hub = entry.runtime_data.hub
    assert [i.key for i in hub.incidents.values()] == [ATTACKER]
    await push(hass, kismet, alert_frame(
        "DEAUTHFLOOD", hash=42, timestamp=ALERT_TS, transmitter_mac=ATTACKER
    ))
    assert incidents == []
    assert hub.open_incidents()[0].count == 2


async def test_location_on_alert_and_incident(
    hass: HomeAssistant, kismet: FakeKismet, frozen: FrozenDateTimeFactory
) -> None:
    """With zones set, every alert is looked up for location, even with a channel."""
    kismet.devices[ATTACKER] = [
        {
            "kismet.device.base.phyname": "IEEE802.11",
            "kismet.device.base.channel": "153",
            "kismet.device.base.frequency": 5765000,
            "kismet.device.base.last_time": ALERT_TS,
            "kismet.device.base.seenby": [seen(U6L_5, -71, last=ALERT_TS),
                                          seen(FHD2_5, -49, last=ALERT_TS)],
        }
    ]
    entry = entry_with(**{
        CONF_SENSOR_ZONES: "u6l: server end\nfhd: server end\nfhd2: bedroom end",
        CONF_LOCATION_MARGIN: 6,
    })
    await setup(hass, entry)
    alerts = async_capture_events(hass, "kismet_alert")
    incidents = async_capture_events(hass, "kismet_incident")
    await push(hass, kismet, alert_frame("DEAUTHFLOOD", channel="6", transmitter_mac=ATTACKER))

    data = alerts[0].data
    assert data["channel"] == "6"  # Kismet's channel is kept
    assert data["location"] == "bedroom end"
    assert data["location_margin_db"] == 22.0
    assert data["signals"] == {"fhd2-5": -49, "u6l-5": -71}
    assert incidents[0].data["location"] == "bedroom end"
    assert kismet.device_lookups == [ATTACKER]


async def test_options_validate_bssids_and_zones(
    hass: HomeAssistant, kismet: FakeKismet, config_entry: MockConfigEntry
) -> None:
    await setup(hass, config_entry)
    base = {
        "scan_interval": 30, "active_window": 300, "min_severity": "medium",
        "source_down_grace": 120, CONF_INCIDENT_GAP: 300, CONF_LOCATION_MARGIN: 6,
    }
    result = await hass.config_entries.options.async_init(config_entry.entry_id)
    assert "u6l" in result["description_placeholders"]["hosts"]
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {**base, CONF_OWN_BSSIDS: ["not-a-mac"]}
    )
    assert result["errors"] == {CONF_OWN_BSSIDS: "invalid_mac"}
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {**base, CONF_OWN_BSSIDS: [], CONF_SENSOR_ZONES: "u6l server end"}
    )
    assert result["errors"] == {CONF_SENSOR_ZONES: "invalid_zones"}
    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        {
            **base,
            CONF_OWN_BSSIDS: ["90-41-b2-e6-07-5f"],
            CONF_OWN_ONLY_ALERTS: ["chanchange", "BEACONRATE"],
            CONF_SENSOR_ZONES: "  u6l: server end\n",
        },
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    assert config_entry.options[CONF_OWN_BSSIDS] == ["90:41:B2:E6:07:5F"]
    assert config_entry.options[CONF_OWN_ONLY_ALERTS] == ["BEACONRATE", "CHANCHANGE"]
    assert config_entry.options[CONF_SENSOR_ZONES] == "u6l: server end"
    assert config_entry.runtime_data.stream.zones == {"u6l": "server end"}


async def test_incident_escalates_when_it_reaches_own_network(
    hass: HomeAssistant, kismet: FakeKismet, frozen: FrozenDateTimeFactory
) -> None:
    """Same severity, but now about your AP: escalate so a push rule can act."""
    entry = entry_with(**{CONF_OWN_BSSIDS: [OWN]})
    await setup(hass, entry)
    incidents = async_capture_events(hass, "kismet_incident")
    await push(hass, kismet, alert_frame(
        "DEAUTHFLOOD", severity=10, transmitter_mac=ATTACKER, dest_mac=NEIGHBOR
    ))
    await push(hass, kismet, alert_frame(
        "DEAUTHFLOOD", severity=10, hash=2, transmitter_mac=ATTACKER, dest_mac=OWN
    ))
    await push(hass, kismet, alert_frame(
        "DEAUTHFLOOD", severity=10, hash=3, transmitter_mac=ATTACKER, dest_mac=OWN
    ))
    await push(hass, kismet, alert_frame(
        "DEAUTHFLOOD", severity=15, hash=4, transmitter_mac=ATTACKER, dest_mac=OWN
    ))
    assert [(e.data["phase"], e.data["own_network"], e.data["escalation"]) for e in incidents] == [
        ("opened", False, None),
        ("escalated", True, "own_network"),
        ("escalated", True, "severity"),
    ]


async def test_attack_on_several_own_bssids_is_one_incident(
    hass: HomeAssistant, kismet: FakeKismet, frozen: FrozenDateTimeFactory
) -> None:
    """A burst that hits both of your APs opens one incident, not one per BSSID."""
    own2 = "02:00:00:00:00:02"
    entry = entry_with(**{CONF_OWN_BSSIDS: [OWN, own2]})
    await setup(hass, entry)
    incidents = async_capture_events(hass, "kismet_incident")

    await push(hass, kismet, alert_frame(
        "BCASTDISCON", severity=10, hash=1, channel="40", transmitter_mac=OWN, source_mac=OWN
    ))
    await push(hass, kismet, alert_frame(
        "BCASTDISCON", severity=10, hash=2, timestamp=ALERT_TS + 20, channel="40",
        transmitter_mac=own2, source_mac=own2,
    ))
    # Severity rises on the second BSSID: one escalation of the same incident.
    await push(hass, kismet, alert_frame(
        "DOT11CSASPOOF", severity=15, hash=3, timestamp=ALERT_TS + 25, channel="40",
        transmitter_mac=own2, source_mac=own2,
    ))
    assert [e.data["phase"] for e in incidents] == ["opened", "escalated"]
    data = incidents[-1].data
    assert data["transmitter"] == OWN
    assert data["transmitters"] == [OWN, own2]
    assert data["count"] == 3
    assert data["targets"] == []  # the other BSSID is a transmitter, not a target
    open_eid = eid(hass, "sensor", f"{entry.entry_id}:server:open_incidents")
    assert hass.states.get(open_eid).state == "1"

    # Someone else's transmitter stays separate, even on your network.
    await push(hass, kismet, alert_frame(
        "DEAUTHFLOOD", severity=15, hash=4, timestamp=ALERT_TS + 26, transmitter_mac=ATTACKER
    ))
    assert hass.states.get(open_eid).state == "2"


async def test_own_bssid_after_the_merge_window_is_separate(
    hass: HomeAssistant, kismet: FakeKismet, frozen: FrozenDateTimeFactory
) -> None:
    own2 = "02:00:00:00:00:02"
    entry = entry_with(**{CONF_OWN_BSSIDS: [OWN, own2], CONF_INCIDENT_GAP: 600})
    await setup(hass, entry)
    incidents = async_capture_events(hass, "kismet_incident")
    await push(hass, kismet, alert_frame("BCASTDISCON", hash=1, transmitter_mac=OWN))
    await push(hass, kismet, alert_frame(
        "BCASTDISCON", hash=2, timestamp=ALERT_TS + 90, transmitter_mac=own2
    ))
    assert [(e.data["phase"], e.data["transmitters"]) for e in incidents] == [
        ("opened", [OWN]),
        ("opened", [own2]),
    ]
