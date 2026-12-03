"""Eventbus and alert handling tests."""

from __future__ import annotations

import asyncio
import copy
from datetime import timedelta

import aiohttp
from freezegun.api import FrozenDateTimeFactory
from homeassistant.config_entries import SOURCE_REAUTH
from homeassistant.const import STATE_OFF, STATE_ON
from homeassistant.core import HomeAssistant
import pytest
from pytest_homeassistant_custom_component.common import (
    MockConfigEntry,
    async_capture_events,
    async_fire_time_changed,
)

from custom_components.kismet.api import KismetAuthError, KismetConnectionError
from custom_components.kismet.const import CONF_ACTIVE_WINDOW, DOMAIN
from custom_components.kismet.models import KismetAlert

from .conftest import ALERT_TS, TEST_KEY, FakeKismet, FakeMessage, load_fixture
from .test_init import eid, setup


def alert_frame(header: str = "APSPOOF", **overrides) -> dict:
    """An eventbus frame with a modified alert."""
    frame = load_fixture("eventbus_alert.json")
    frame["ALERT"]["kismet.alert.header"] = header
    for key, value in overrides.items():
        frame["ALERT"][f"kismet.alert.{key}"] = value
    return frame


async def drain(hass: HomeAssistant, kismet: FakeKismet) -> None:
    """Let the eventbus task consume everything queued."""
    while not kismet.ws.queue.empty():  # noqa: ASYNC110 - queue has no "drained" event
        await asyncio.sleep(0)
    await asyncio.sleep(0)
    await hass.async_block_till_done()


async def push(hass: HomeAssistant, kismet: FakeKismet, frame: dict) -> None:
    kismet.ws.feed(frame)
    await drain(hass, kismet)


@pytest.mark.parametrize(
    ("level", "text"),
    [(0, "info"), (5, "low"), (10, "medium"), (15, "high"), (20, "critical"), (12, "medium")],
)
def test_severity_mapping(level: int, text: str) -> None:
    """Kismet severity enum → text."""
    alert = KismetAlert.from_json({"kismet.alert.header": "X", "kismet.alert.severity": level})
    assert alert.severity == text


async def test_alert_fires_bus_event_and_event_entity(
    hass: HomeAssistant,
    kismet: FakeKismet,
    config_entry: MockConfigEntry,
    frozen: FrozenDateTimeFactory,
) -> None:
    """An eventbus ALERT becomes a kismet_alert bus event and an event entity state."""
    await setup(hass, config_entry)
    events = async_capture_events(hass, "kismet_alert")
    await push(hass, kismet, alert_frame())

    assert len(events) == 1
    data = events[0].data
    assert data == {
        "entry_id": config_entry.entry_id,
        "header": "APSPOOF",
        "class": "SPOOF",
        "severity": "high",
        "severity_level": 15,
        "text": data["text"],
        "transmitter_mac": "02:00:00:00:00:AA",
        "source_mac": "02:00:00:00:00:AA",
        "dest_mac": "FF:FF:FF:FF:FF:FF",
        "other_mac": None,
        "channel": "6",
        "frequency_mhz": 2437.0,
        "channel_from_device": False,
        "timestamp": "2025-12-01T12:00:00.123456+00:00",
        "hash": 3735928559,
        "backfilled": False,
        "own_network": False,
        "neighbor": False,
        "incident_id": "0200000000aa-1764590400",
        "location": None,
        "location_margin_db": None,
        "signals": None,
    }
    assert "APSPOOF rule" in data["text"]

    state = hass.states.get(eid(hass, "event", f"{config_entry.entry_id}:server:alert"))
    assert state.attributes["event_type"] == "apspoof"
    assert state.attributes["severity"] == "high"
    assert "other" in state.attributes["event_types"]
    assert "noclientmfp" in state.attributes["event_types"]
    # defined later by rf-jamwatch, so always listed
    assert {"rfjamming", "rfinterference"} <= set(state.attributes["event_types"])

    # Unknown header → "other".
    await push(hass, kismet, alert_frame("NEWALERT", hash=1))
    state = hass.states.get(eid(hass, "event", f"{config_entry.entry_id}:server:alert"))
    assert state.attributes["event_type"] == "other"
    assert state.attributes["header"] == "NEWALERT"

    rate = hass.states.get(eid(hass, "sensor", f"{config_entry.entry_id}:server:alert_rate"))
    assert rate.state == "2"


async def test_duplicates_and_junk_ignored(
    hass: HomeAssistant,
    kismet: FakeKismet,
    config_entry: MockConfigEntry,
    frozen: FrozenDateTimeFactory,
) -> None:
    """Same hash+time is dropped; non-alert frames are ignored."""
    await setup(hass, config_entry)
    events = async_capture_events(hass, "kismet_alert")
    await push(hass, kismet, alert_frame())
    await push(hass, kismet, alert_frame())
    await push(hass, kismet, {"MESSAGE": {"kismet.messagebus.message_string": "hi"}})
    await push(hass, kismet, ["not", "a", "dict"])
    kismet.ws.queue.put_nowait(FakeMessage(aiohttp.WSMsgType.TEXT, "{not json"))
    await drain(hass, kismet)
    assert len(events) == 1
    assert config_entry.runtime_data.stream.connected


@pytest.mark.parametrize(
    ("header", "group"),
    [
        ("APSPOOF", "evil_twin"),
        ("DEAUTHFLOOD", "deauth"),
        ("BCASTDISCON", "deauth"),
        ("CHANCHANGE", "channel_change"),
        ("RFJAMMING", "jamming"),
    ],
)
async def test_active_sensor_self_clears(
    hass: HomeAssistant,
    kismet: FakeKismet,
    frozen: FrozenDateTimeFactory,
    header: str,
    group: str,
) -> None:
    """Matching alerts switch the active sensor on until the window passes."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        unique_id="http://192.0.2.10:2501",
        data={"url": "http://192.0.2.10:2501", "api_key": TEST_KEY, "verify_ssl": True},
        options={CONF_ACTIVE_WINDOW: 120},
    )
    await setup(hass, entry)
    sensor = eid(hass, "binary_sensor", f"{entry.entry_id}:server:active_{group}")
    any_sensor = eid(hass, "binary_sensor", f"{entry.entry_id}:server:active_any_alert")
    assert hass.states.get(sensor).state == STATE_OFF

    await push(hass, kismet, alert_frame(header, severity=15))
    state = hass.states.get(sensor)
    assert state.state == STATE_ON
    assert state.attributes["count"] == 1
    assert state.attributes["last_header"] == header
    assert hass.states.get(any_sensor).state == STATE_ON

    # A second alert extends the window.
    frozen.tick(timedelta(seconds=100))
    await push(hass, kismet, alert_frame(header, hash=2, timestamp=ALERT_TS + 100))
    frozen.tick(timedelta(seconds=60))
    async_fire_time_changed(hass)
    await hass.async_block_till_done()
    assert hass.states.get(sensor).state == STATE_ON

    frozen.tick(timedelta(seconds=61))
    async_fire_time_changed(hass)
    await hass.async_block_till_done()
    assert hass.states.get(sensor).state == STATE_OFF


async def test_any_alert_respects_min_severity(
    hass: HomeAssistant,
    kismet: FakeKismet,
    config_entry: MockConfigEntry,
    frozen: FrozenDateTimeFactory,
) -> None:
    """Low-severity alerts do not trip "any alert" at the default (medium)."""
    await setup(hass, config_entry)
    any_sensor = eid(hass, "binary_sensor", f"{config_entry.entry_id}:server:active_any_alert")
    await push(hass, kismet, alert_frame("NOCLIENTMFP", severity=5))
    assert hass.states.get(any_sensor).state == STATE_OFF
    await push(hass, kismet, alert_frame("SOURCEERROR", severity=10, hash=5))
    assert hass.states.get(any_sensor).state == STATE_ON


async def test_reconnect_backfills_missed_alerts(
    hass: HomeAssistant,
    kismet: FakeKismet,
    config_entry: MockConfigEntry,
    frozen: FrozenDateTimeFactory,
) -> None:
    """After a drop the stream reconnects and replays missed alerts once."""
    await setup(hass, config_entry)
    stream = config_entry.runtime_data.stream
    sleeps: list[float] = []

    async def fast_sleep(delay: float) -> None:
        sleeps.append(delay)

    stream._sleep = fast_sleep
    events = async_capture_events(hass, "kismet_alert")

    # Seen live before the drop.
    seen = alert_frame("CHANCHANGE", hash=10, timestamp=ALERT_TS - 2)
    await push(hass, kismet, seen)

    # Server backlog has the seen one, one raised while we were away, and an old one.
    missed = alert_frame("DEAUTHFLOOD", hash=11, timestamp=ALERT_TS + 20)["ALERT"]
    old = alert_frame("APSPOOF", hash=12, timestamp=ALERT_TS - 3600)["ALERT"]
    kismet.backlog = [copy.deepcopy(seen["ALERT"]), missed, old]

    kismet.connected.clear()
    first = kismet.ws
    first.end()
    await asyncio.wait_for(kismet.connected.wait(), 5)
    await hass.async_block_till_done()

    assert len(kismet.sockets) == 2
    assert first.closed
    assert kismet.ws.sent == [{"SUBSCRIBE": "ALERT"}]
    assert sleeps == [1.0]
    headers = [(e.data["header"], e.data["backfilled"]) for e in events]
    assert headers == [("CHANCHANGE", False), ("DEAUTHFLOOD", True)]
    assert stream.connected
    assert stream.connect_count == 2


async def test_backoff_grows_and_caps(
    hass: HomeAssistant,
    kismet: FakeKismet,
    config_entry: MockConfigEntry,
) -> None:
    """Connection errors back off exponentially up to 60 s."""
    await setup(hass, config_entry)
    stream = config_entry.runtime_data.stream
    sleeps: list[float] = []

    async def fast_sleep(delay: float) -> None:
        sleeps.append(delay)

    stream._sleep = fast_sleep
    kismet.ws_errors = [KismetConnectionError("refused")] * 8
    kismet.connected.clear()
    kismet.ws.end()
    await asyncio.wait_for(kismet.connected.wait(), 5)
    await hass.async_block_till_done()
    assert sleeps == [1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 60.0, 60.0, 60.0]
    assert stream.connected


async def test_eventbus_auth_failure_starts_reauth(
    hass: HomeAssistant,
    kismet: FakeKismet,
    config_entry: MockConfigEntry,
) -> None:
    """A 401 on the websocket stops reconnecting and starts reauth."""
    await setup(hass, config_entry)
    stream = config_entry.runtime_data.stream

    async def fast_sleep(delay: float) -> None:
        return

    stream._sleep = fast_sleep
    kismet.ws_errors = [KismetAuthError("401")]
    kismet.ws.end()
    await hass.async_block_till_done(wait_background_tasks=True)

    assert not stream.connected
    assert stream.auth_failed
    assert len(kismet.sockets) == 1
    flows = hass.config_entries.flow.async_progress()
    assert [f["context"]["source"] for f in flows] == [SOURCE_REAUTH]
    eventbus = eid(hass, "binary_sensor", f"{config_entry.entry_id}:server:eventbus")
    assert hass.states.get(eventbus).state == STATE_OFF


async def test_startup_loads_last_hour_without_events(
    hass: HomeAssistant,
    kismet: FakeKismet,
    config_entry: MockConfigEntry,
    frozen: FrozenDateTimeFactory,
) -> None:
    """After a restart the alert rate and open windows come back; no events refire."""
    recent = alert_frame("APSPOOF", hash=20, timestamp=ALERT_TS - 60, severity=15)
    kismet.backlog = [
        recent["ALERT"],
        alert_frame("CHANCHANGE", hash=21, timestamp=ALERT_TS - 1800)["ALERT"],
        alert_frame("DEAUTHFLOOD", hash=22, timestamp=ALERT_TS - 7200)["ALERT"],
    ]
    events = async_capture_events(hass, "kismet_alert")
    await setup(hass, config_entry)
    await asyncio.wait_for(kismet.connected.wait(), 5)
    await hass.async_block_till_done()

    entry_id = config_entry.entry_id
    assert config_entry.runtime_data.hub.alert_rate() == 2
    assert hass.states.get(eid(hass, "binary_sensor", f"{entry_id}:server:active_evil_twin")).state == STATE_ON
    assert hass.states.get(eid(hass, "binary_sensor", f"{entry_id}:server:active_deauth")).state == STATE_OFF
    assert events == []

    # The same alert arriving live afterwards is a duplicate.
    await push(hass, kismet, recent)
    assert events == []
    await push(hass, kismet, alert_frame("APSPOOF", hash=23, timestamp=ALERT_TS))
    assert len(events) == 1


async def test_missing_channel_filled_from_device(
    hass: HomeAssistant,
    kismet: FakeKismet,
    config_entry: MockConfigEntry,
    frozen: FrozenDateTimeFactory,
) -> None:
    """A 5 GHz alert with channel 0 gets the transmitter's channel, cached per MAC."""
    mac = "02:00:00:00:00:BB"
    kismet.devices[mac] = [
        {
            "kismet.device.base.phyname": "IEEE802.11",
            "kismet.device.base.channel": "149",
            "kismet.device.base.frequency": 5745000,
            "kismet.device.base.last_time": ALERT_TS,
        }
    ]
    await setup(hass, config_entry)
    events = async_capture_events(hass, "kismet_alert")

    await push(hass, kismet, alert_frame("CHANCHANGE", channel="0", frequency=0, transmitter_mac=mac))
    await push(
        hass,
        kismet,
        alert_frame("CHANCHANGE", channel="0", frequency=0, transmitter_mac=mac, hash=31),
    )
    # Kismet gave a channel: no lookup.
    await push(hass, kismet, alert_frame("APSPOOF", channel="6", hash=32))

    data = [e.data for e in events]
    assert [(d["channel"], d["frequency_mhz"], d["channel_from_device"]) for d in data] == [
        ("149", 5745.0, True),
        ("149", 5745.0, True),
        ("6", 2437.0, False),
    ]
    assert kismet.device_lookups == [mac]


async def test_channel_lookup_failure_keeps_alert(
    hass: HomeAssistant,
    kismet: FakeKismet,
    config_entry: MockConfigEntry,
    frozen: FrozenDateTimeFactory,
) -> None:
    kismet.device_error = KismetConnectionError("HTTP 500")
    await setup(hass, config_entry)
    events = async_capture_events(hass, "kismet_alert")
    await push(hass, kismet, alert_frame("CHANCHANGE", channel="0", frequency=0))
    assert len(events) == 1
    assert events[0].data["channel"] is None
    assert events[0].data["channel_from_device"] is False
