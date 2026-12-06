"""ESP32-C5 jamming detector through rf-jamwatch: subentry flow, entities, commands.

jamwatch's detector API is faked; tokens are fake. No test talks to a real detector.
"""

from __future__ import annotations

from collections.abc import Generator
import copy
from typing import Any
from unittest.mock import patch

from homeassistant.config_entries import SOURCE_USER, ConfigSubentryData
from homeassistant.const import STATE_UNAVAILABLE, STATE_UNKNOWN
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import (
    device_registry as dr,
    entity_registry as er,
    issue_registry as ir,
)
import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry
from pytest_homeassistant_custom_component.test_util.aiohttp import AiohttpClientMocker

from custom_components.kismet.const import DOMAIN
from custom_components.kismet.diagnostics import async_get_config_entry_diagnostics
from custom_components.kismet.jamdetector import (
    DetectorAuthError,
    DetectorClient,
    DetectorCommandError,
    DetectorConnectionError,
    DetectorError,
    DetectorNoTokenError,
    DetectorState,
)

from .conftest import TEST_KEY, TEST_URL, FakeKismet
from .test_init import eid, setup

TOKEN = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"  # fake
OTHER_TOKEN = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"  # fake
HOST = "192.0.2.20"
PORT = 2502

PARAMS = [
    {"k": "learn_s", "n": "Learn time", "u": "s", "min": 10, "max": 300, "step": 10},
    {"k": "wide_db", "n": "Wideband rise", "u": "dB", "min": 3, "max": 30, "step": 1},
    {"k": "weight", "n": "2.4 sweeps per 5 GHz", "u": "", "min": 1, "max": 6, "step": 1},
    {"k": "brightness", "n": "Brightness", "u": "%", "min": 10, "max": 100, "step": 5},
]


def band(**kw) -> dict[str, Any]:
    rec = {
        "state": "normal",
        "kind": "none",
        "scan": True,
        "alarm": False,
        "learn_pct": 100,
        "floor_db": 0.4,
        "occupancy_pct": 20,
        "clipped_pct": 0,
        "duty_pct": 33,
        "alarms": 0,
        "last_alarm_kind": "none",
        "raised_for_s": None,
    }
    rec.update(kw)
    return rec


def api_state(model: str = "ESP32-C5 (headless)") -> dict[str, Any]:
    return {
        "connected": True,
        "device": {"id": "3844befeffba", "fw": "1.1.0", "model": model, "bands": ["2.4", "5"]},
        "uptime_s": 900.0,
        "boot": 1,
        "last_status_age_s": 2.0,
        "alert": None,
        "params": PARAMS,
        "settings": {
            "beep": False,
            "scan": 3,
            "learn_s": 60,
            "wide_db": 10,
            "weight": 2,
            "brightness": 80,
        },
        "bands": {"2.4": band(), "5": band(occupancy_pct=3)},
        "events": [],
    }


class FakeJamwatch:
    """In-memory detector API: one board behind jamwatch."""

    def __init__(self) -> None:
        self.data = api_state()
        self.token = TOKEN
        self.reachable = True
        self.commands: list[dict[str, Any]] = []
        self.refuse: str | None = None
        self.seq = 0

    def _check(self, client: DetectorClient) -> None:
        if not self.reachable:
            raise DetectorConnectionError(f"{client.host}: ClientConnectorError")
        if not self.token:
            raise DetectorNoTokenError(f"{client.host}: no API_TOKEN set on jamwatch")
        if client._token != self.token:  # noqa: SLF001
            raise DetectorAuthError(f"{client.host}: token rejected")

    async def get(self, client: DetectorClient) -> DetectorState:
        self._check(client)
        return DetectorState.from_json(copy.deepcopy(self.data))

    async def command(self, client: DetectorClient, body: dict[str, Any]) -> None:
        self._check(client)
        if self.refuse:
            raise DetectorCommandError(self.refuse)
        self.commands.append(body)
        if body["c"] == "set":
            self.data["settings"][body["k"]] = body["v"]

    def change(self, b: str, to: str, kind: str = "none", frm: str = "normal") -> None:
        """The board changes state; jamwatch logs the event."""
        self.seq += 1
        self.data["bands"][b].update(state=to, kind=kind, alarm=to == "alarm")
        self.data["events"].append(
            {"seq": self.seq, "at": 1.0, "band": b, "from": frm, "to": to, "kind": kind,
             "floor_db": 12.0}
        )


@pytest.fixture
def jamwatch() -> Generator[FakeJamwatch]:
    fake = FakeJamwatch()

    async def _get(client):
        return await fake.get(client)

    async def _command(client, body):
        return await fake.command(client, body)

    with (
        patch.object(DetectorClient, "get", _get),
        patch.object(DetectorClient, "command", _command),
    ):
        yield fake


def entry_with_detector() -> MockConfigEntry:
    return MockConfigEntry(
        domain=DOMAIN,
        title="Kismet",
        unique_id=TEST_URL,
        data={"url": TEST_URL, "api_key": TEST_KEY, "verify_ssl": True},
        subentries_data=[
            ConfigSubentryData(
                data={"host": HOST, "port": PORT, "token": TOKEN},
                subentry_type="jam_detector",
                title="Server room detector",
                unique_id=f"{HOST}:{PORT}",
            )
        ],
    )


def uid(entry: MockConfigEntry, key: str) -> str:
    sub_id = next(iter(entry.subentries))
    return f"{entry.entry_id}:jam:{sub_id}:{key}"


def detector_of(entry: MockConfigEntry):
    return next(iter(entry.runtime_data.detectors.values()))


async def refresh(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    await detector_of(entry).async_refresh()
    await hass.async_block_till_done()


# --- the client ----------------------------------------------------------------------


async def test_client_never_leaks_the_token(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    from homeassistant.helpers.aiohttp_client import async_get_clientsession

    url = f"http://{HOST}:{PORT}/api/detector"
    client = DetectorClient(async_get_clientsession(hass), HOST, PORT, TOKEN)
    aioclient_mock.get(url, json=api_state())
    state = await client.get()
    assert state.model == "ESP32-C5 (headless)"
    assert state.headless
    assert state.band_state("2.4") == "normal"
    assert aioclient_mock.mock_calls[-1][3]["Authorization"] == f"Bearer {TOKEN}"

    for status, exc in ((401, DetectorAuthError), (503, DetectorNoTokenError), (404, DetectorError)):
        aioclient_mock.clear_requests()
        aioclient_mock.get(url, status=status, json={"err": "x"})
        with pytest.raises(exc) as err:
            await client.get()
        assert TOKEN not in str(err.value)

    aioclient_mock.clear_requests()
    aioclient_mock.get(url, json={"not": "it"})
    with pytest.raises(DetectorError):
        await client.get()

    aioclient_mock.clear_requests()
    aioclient_mock.post(url + "/command", json={"ok": True})
    await client.command({"c": "set", "k": "wide_db", "v": 8})
    assert aioclient_mock.mock_calls[-1][2] == {"c": "set", "k": "wide_db", "v": 8}

    aioclient_mock.clear_requests()
    aioclient_mock.post(url + "/command", status=502, json={"ok": False, "err": "busy"})
    with pytest.raises(DetectorCommandError, match="busy"):
        await client.command({"c": "relearn"})


def test_band_state_off_and_unknown() -> None:
    data = api_state()
    data["bands"]["5"]["scan"] = False
    state = DetectorState.from_json(data)
    assert state.band_state("5") == "off"
    data["connected"] = False
    assert DetectorState.from_json(data).band_state("2.4") is None


# --- the subentry flow ---------------------------------------------------------------


async def test_add_detector_flow(
    hass: HomeAssistant, kismet: FakeKismet, config_entry: MockConfigEntry, jamwatch
) -> None:
    await setup(hass, config_entry)
    result = await hass.config_entries.subentries.async_init(
        (config_entry.entry_id, "jam_detector"), context={"source": SOURCE_USER}
    )
    assert result["type"] is FlowResultType.FORM
    user = {"name": "Server room detector", "host": f"http://{HOST}/", "port": PORT}

    result = await hass.config_entries.subentries.async_configure(
        result["flow_id"], {**user, "token": OTHER_TOKEN}
    )
    assert result["errors"] == {"base": "detector_token_rejected"}

    jamwatch.token = ""
    result = await hass.config_entries.subentries.async_configure(
        result["flow_id"], {**user, "token": TOKEN}
    )
    assert result["errors"] == {"base": "detector_no_token"}

    jamwatch.token = TOKEN
    jamwatch.reachable = False
    result = await hass.config_entries.subentries.async_configure(
        result["flow_id"], {**user, "token": TOKEN}
    )
    assert result["errors"] == {"base": "cannot_connect"}

    jamwatch.reachable = True
    result = await hass.config_entries.subentries.async_configure(
        result["flow_id"], {**user, "token": TOKEN}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    sub = next(iter(config_entry.subentries.values()))
    assert sub.data == {"host": HOST, "port": PORT, "token": TOKEN}
    assert sub.unique_id == f"{HOST}:{PORT}"
    # The entry reloaded with the detector.
    assert hass.states.get(eid(hass, "binary_sensor", uid(config_entry, "detector_alarm_24")))

    result = await hass.config_entries.subentries.async_init(
        (config_entry.entry_id, "jam_detector"), context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.subentries.async_configure(
        result["flow_id"], {**user, "token": TOKEN}
    )
    assert result["errors"] == {"base": "already_configured"}


async def test_reconfigure_keeps_the_token(
    hass: HomeAssistant, kismet: FakeKismet, jamwatch
) -> None:
    entry = entry_with_detector()
    await setup(hass, entry)
    sub_id = next(iter(entry.subentries))
    result = await entry.start_subentry_reconfigure_flow(hass, sub_id)
    assert result["type"] is FlowResultType.FORM
    result = await hass.config_entries.subentries.async_configure(
        result["flow_id"], {"name": "Rack detector", "host": HOST, "port": PORT}
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    await hass.async_block_till_done()
    sub = entry.subentries[sub_id]
    assert sub.title == "Rack detector"
    assert sub.data["token"] == TOKEN


# --- entities ------------------------------------------------------------------------


async def test_entities_follow_the_board(
    hass: HomeAssistant, kismet: FakeKismet, jamwatch
) -> None:
    entry = entry_with_detector()
    await setup(hass, entry)

    def state(platform: str, key: str):
        return hass.states.get(eid(hass, platform, uid(entry, key)))

    assert state("binary_sensor", "detector_alarm_24").state == "off"
    assert state("binary_sensor", "detector_connected").state == "on"
    assert state("sensor", "detector_state_24").state == "normal"
    assert state("sensor", "detector_kind_5").state == "none"
    assert state("sensor", "detector_floor_24").state == "0.4"
    assert state("sensor", "detector_occupancy_5").state == "3"
    assert state("select", "detector_scan").state == "both"
    assert state("number", "detector_set_wide_db").state == "10"
    assert state("number", "detector_set_learn_s").attributes["step"] == 10

    # Headless: no buzzer and no screen.
    reg = er.async_get(hass)
    assert reg.async_get_entity_id("switch", DOMAIN, uid(entry, "detector_beep")) is None
    assert reg.async_get_entity_id("number", DOMAIN, uid(entry, "detector_set_brightness")) is None

    device = dr.async_get(hass).async_get_device_by_identifier(
        (DOMAIN, f"{entry.entry_id}:jam:{next(iter(entry.subentries))}"), entry.entry_id
    )
    assert device.model == "ESP32-C5 (headless)"
    assert device.sw_version == "1.1.0"
    assert device.serial_number == "3844befeffba"

    jamwatch.change("2.4", "alarm", "wideband")
    jamwatch.data["bands"]["5"]["scan"] = False
    await refresh(hass, entry)
    assert state("binary_sensor", "detector_alarm_24").state == "on"
    assert state("binary_sensor", "detector_alarm_24").attributes["kind"] == "wideband"
    assert state("sensor", "detector_kind_24").state == "wideband"
    assert state("sensor", "detector_state_5").state == "off"
    assert state("sensor", "detector_occupancy_5").state == STATE_UNKNOWN

    jamwatch.data["bands"]["2.4"].update(state="learning", learn_pct=40)
    await refresh(hass, entry)
    assert state("sensor", "detector_floor_24").state == STATE_UNKNOWN  # no baseline yet

    jamwatch.data["connected"] = False
    await refresh(hass, entry)
    assert state("binary_sensor", "detector_connected").state == "off"
    assert state("sensor", "detector_state_24").state == STATE_UNKNOWN

    jamwatch.reachable = False
    await refresh(hass, entry)
    assert state("sensor", "detector_state_24").state == STATE_UNAVAILABLE


async def test_board_with_a_screen_gets_beep_and_brightness(
    hass: HomeAssistant, kismet: FakeKismet, jamwatch
) -> None:
    jamwatch.data = api_state(model="ESP32-C5-Touch-LCD-3.5")
    entry = entry_with_detector()
    await setup(hass, entry)
    beep = eid(hass, "switch", uid(entry, "detector_beep"))
    assert hass.states.get(beep).state == "off"
    assert hass.states.get(eid(hass, "number", uid(entry, "detector_set_brightness")))
    await hass.services.async_call("switch", "turn_on", {"entity_id": beep}, blocking=True)
    assert jamwatch.commands == [{"c": "set", "k": "beep", "v": True}]
    assert hass.states.get(beep).state == "on"


async def test_settings_added_when_the_board_first_answers(
    hass: HomeAssistant, kismet: FakeKismet, jamwatch
) -> None:
    jamwatch.reachable = False
    entry = entry_with_detector()
    await setup(hass, entry)  # the Kismet entry still loads
    assert entry.runtime_data.detectors
    reg = er.async_get(hass)
    assert reg.async_get_entity_id("number", DOMAIN, uid(entry, "detector_set_wide_db")) is None
    jamwatch.reachable = True
    await refresh(hass, entry)
    assert hass.states.get(eid(hass, "number", uid(entry, "detector_set_wide_db"))).state == "10"


async def test_commands(hass: HomeAssistant, kismet: FakeKismet, jamwatch) -> None:
    entry = entry_with_detector()
    await setup(hass, entry)
    await hass.services.async_call(
        "button", "press", {"entity_id": eid(hass, "button", uid(entry, "detector_relearn"))},
        blocking=True,
    )
    scan = eid(hass, "select", uid(entry, "detector_scan"))
    await hass.services.async_call(
        "select", "select_option", {"entity_id": scan, "option": "band_5"}, blocking=True
    )
    wide = eid(hass, "number", uid(entry, "detector_set_wide_db"))
    await hass.services.async_call(
        "number", "set_value", {"entity_id": wide, "value": 8}, blocking=True
    )
    assert jamwatch.commands == [
        {"c": "relearn"},
        {"c": "set", "k": "scan", "v": 2},
        {"c": "set", "k": "wide_db", "v": 8},
    ]
    assert hass.states.get(scan).state == "band_5"
    assert hass.states.get(wide).state == "8"

    jamwatch.refuse = "not connected"
    with pytest.raises(HomeAssistantError, match="not connected"):
        await hass.services.async_call(
            "number", "set_value", {"entity_id": wide, "value": 9}, blocking=True
        )


async def test_events_fire_once_and_in_order(
    hass: HomeAssistant, kismet: FakeKismet, jamwatch
) -> None:
    jamwatch.change("2.4", "suspect", "swept")  # before HA started: not replayed
    entry = entry_with_detector()
    await setup(hass, entry)
    ev24 = eid(hass, "event", uid(entry, "detector_event_24"))
    assert hass.states.get(ev24).state == STATE_UNKNOWN

    fired: list[str] = []
    hass.bus.async_listen(
        "state_changed",
        lambda e: fired.append(e.data["new_state"].attributes.get("event_type"))
        if e.data["entity_id"] == ev24 and e.data["old_state"] != e.data["new_state"]
        else None,
    )
    jamwatch.change("2.4", "alarm", "swept", frm="suspect")
    jamwatch.change("2.4", "normal", frm="alarm")
    jamwatch.change("5", "suspect", "pulsed")
    await refresh(hass, entry)
    assert fired == ["alarm", "normal"]
    st = hass.states.get(ev24)
    assert st.attributes["from"] == "alarm"

    await refresh(hass, entry)  # nothing new
    assert fired == ["alarm", "normal"]
    ev5 = hass.states.get(eid(hass, "event", uid(entry, "detector_event_5")))
    assert ev5.attributes["event_type"] == "suspect"
    assert ev5.attributes["kind"] == "pulsed"

    # jamwatch restarted: its numbering starts again.
    jamwatch.data["events"] = []
    jamwatch.seq = 0
    jamwatch.change("2.4", "learning")
    await refresh(hass, entry)
    assert fired[-1] == "learning"


async def test_token_issue_and_diagnostics(
    hass: HomeAssistant, kismet: FakeKismet, jamwatch
) -> None:
    entry = entry_with_detector()
    await setup(hass, entry)
    sub_id = next(iter(entry.subentries))
    issues = ir.async_get(hass)

    jamwatch.token = OTHER_TOKEN
    await refresh(hass, entry)
    issue = issues.async_get_issue(DOMAIN, f"detector_auth_{sub_id}")
    assert issue and issue.translation_key == "detector_token_rejected"

    jamwatch.token = TOKEN
    await refresh(hass, entry)
    assert issues.async_get_issue(DOMAIN, f"detector_auth_{sub_id}") is None

    diag = await async_get_config_entry_diagnostics(hass, entry)
    det = next(iter(diag["jamming_detectors"].values()))
    assert det["data"]["token"] == "**REDACTED**"
    assert det["detector"]["device"]["model"] == "ESP32-C5 (headless)"
    assert TOKEN not in repr(diag)


async def test_unload(hass: HomeAssistant, kismet: FakeKismet, jamwatch) -> None:
    entry = entry_with_detector()
    await setup(hass, entry)
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()
