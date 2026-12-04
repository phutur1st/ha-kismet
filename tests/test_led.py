"""FlexHD LED rings: subentry flow, modes, threat colours, sync and secrets.

The sensor endpoint is faked; tokens are fake. No test talks to a real sensor.
"""

from __future__ import annotations

from collections.abc import Generator
from datetime import timedelta
import logging
from unittest.mock import patch

from freezegun.api import FrozenDateTimeFactory
from homeassistant.config_entries import SOURCE_USER, ConfigSubentryData
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import issue_registry as ir
import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry
from pytest_homeassistant_custom_component.test_util.aiohttp import AiohttpClientMocker

from custom_components.kismet.const import CONF_OWN_BSSIDS, DOMAIN
from custom_components.kismet.diagnostics import async_get_config_entry_diagnostics
from custom_components.kismet.led import (
    LedAuthError,
    LedClient,
    LedConnectionError,
    LedNoTokenError,
    LedState,
    scale,
)

from .conftest import TEST_KEY, TEST_URL, FakeKismet
from .test_alerts import alert_frame, push
from .test_init import eid, setup

TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef"  # fake
OTHER_TOKEN = "fedcba9876543210fedcba9876543210fedcba9876543210"  # fake
HOST = "192.0.2.42"
OWN = "02:00:00:00:00:01"
NEIGHBOR = "02:00:00:00:00:99"

GREEN = (0, 40, 0)
AMBER = (255, 150, 0)
ORANGE = (255, 60, 0)
RED = (255, 0, 0)


class FakeLed:
    """In-memory LED endpoint: one sensor."""

    def __init__(self) -> None:
        self.rgb = (0, 0, 0)
        self.blink = False
        self.capture = "ok"
        self.token = TOKEN
        self.reachable = True
        self.posts: list[tuple[tuple[int, int, int], bool]] = []
        self.gets = 0

    def _check(self, client: LedClient) -> None:
        if not self.reachable:
            raise LedConnectionError(f"{client.host}: ClientConnectorError")
        if not self.token:
            raise LedNoTokenError(f"{client.host}: no LED token set on the sensor")
        if client._token != self.token:  # noqa: SLF001
            raise LedAuthError(f"{client.host}: token rejected")

    def state(self) -> LedState:
        return LedState(rgb=self.rgb, blink=self.blink, capture=self.capture)

    async def get(self, client: LedClient) -> LedState:
        self._check(client)
        self.gets += 1
        return self.state()

    async def set(self, client: LedClient, rgb, blink) -> LedState:
        self._check(client)
        self.rgb, self.blink = tuple(rgb), bool(blink)
        self.posts.append((self.rgb, self.blink))
        return self.state()

    def reboot(self) -> None:
        self.rgb, self.blink = (0, 0, 0), False


@pytest.fixture
def led() -> Generator[FakeLed]:
    fake = FakeLed()

    async def _get(client):
        return await fake.get(client)

    async def _set(client, rgb, blink):
        return await fake.set(client, rgb, blink)

    with (
        patch.object(LedClient, "get", _get),
        patch.object(LedClient, "set", _set),
    ):
        yield fake


def entry_with_ring(**data) -> MockConfigEntry:
    return MockConfigEntry(
        domain=DOMAIN,
        title="Kismet",
        unique_id=TEST_URL,
        data={"url": TEST_URL, "api_key": TEST_KEY, "verify_ssl": True},
        options={CONF_OWN_BSSIDS: [OWN]},
        subentries_data=[
            ConfigSubentryData(
                data={"host": HOST, "port": 8099, "token": TOKEN, **data},
                subentry_type="led_ring",
                title="Bedroom ring",
                unique_id=HOST,
            )
        ],
    )


def ids(entry: MockConfigEntry) -> tuple[str, str, str, str]:
    sub_id = next(iter(entry.subentries))
    base = f"{entry.entry_id}:led:{sub_id}"
    return sub_id, f"{base}:light", f"{base}:led_mode", f"{base}:led_capture"


_HASH = iter(range(1000, 100000))


def frame(header: str, **kw) -> dict:
    """An alert frame with its own hash, so the duplicate filter keeps it."""
    return alert_frame(header, hash=next(_HASH), **kw)


def ring_of(entry: MockConfigEntry):
    return next(iter(entry.runtime_data.leds.values()))


# --- the client ----------------------------------------------------------------------


async def test_client_statuses_never_leak_the_token(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    from homeassistant.helpers.aiohttp_client import async_get_clientsession

    url = f"http://{HOST}:8099/cgi-bin/led"
    client = LedClient(async_get_clientsession(hass), HOST, 8099, TOKEN)
    aioclient_mock.get(url, json={"r": 1, "g": 2, "b": 3, "blink": True, "capture": "down"})
    state = await client.get()
    assert state == LedState(rgb=(1, 2, 3), blink=True, capture="down")
    assert aioclient_mock.mock_calls[-1][3]["Authorization"] == f"Bearer {TOKEN}"

    for status, exc in ((401, LedAuthError), (503, LedNoTokenError)):
        aioclient_mock.clear_requests()
        aioclient_mock.get(url, status=status, json={"error": "x"})
        with pytest.raises(exc) as err:
            await client.get()
        assert TOKEN not in str(err.value)

    aioclient_mock.clear_requests()
    aioclient_mock.post(url, json={"r": 9, "g": 0, "b": 0, "blink": False, "capture": "ok"})
    await client.set((9, 0, 300), False)
    assert aioclient_mock.mock_calls[-1][2] == {"r": 9, "g": 0, "b": 255, "blink": False}


def test_scale() -> None:
    assert scale((255, 150, 0), 128) == (128, 75, 0)
    assert scale((255, 255, 255), 0) == (0, 0, 0)


# --- the subentry flow ---------------------------------------------------------------


async def test_add_ring_flow(
    hass: HomeAssistant, kismet: FakeKismet, config_entry: MockConfigEntry, led: FakeLed
) -> None:
    await setup(hass, config_entry)
    result = await hass.config_entries.subentries.async_init(
        (config_entry.entry_id, "led_ring"), context={"source": SOURCE_USER}
    )
    assert result["type"] is FlowResultType.FORM
    user = {"name": "Bedroom ring", "host": f"http://{HOST}/", "port": 8099}

    result = await hass.config_entries.subentries.async_configure(
        result["flow_id"], {**user, "token": OTHER_TOKEN}
    )
    assert result["errors"] == {"base": "led_token_rejected"}

    led.token = ""
    result = await hass.config_entries.subentries.async_configure(
        result["flow_id"], {**user, "token": TOKEN}
    )
    assert result["errors"] == {"base": "led_no_token"}

    led.token = TOKEN
    led.reachable = False
    result = await hass.config_entries.subentries.async_configure(
        result["flow_id"], {**user, "token": TOKEN}
    )
    assert result["errors"] == {"base": "cannot_connect"}

    led.reachable = True
    result = await hass.config_entries.subentries.async_configure(
        result["flow_id"], {**user, "token": TOKEN}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    sub = next(iter(config_entry.subentries.values()))
    assert sub.data == {"host": HOST, "port": 8099, "token": TOKEN}
    assert sub.unique_id == HOST
    # The entry reloaded with the ring: threat mode, no incident -> dim green.
    assert led.posts[-1] == (GREEN, False)

    result = await hass.config_entries.subentries.async_init(
        (config_entry.entry_id, "led_ring"), context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.subentries.async_configure(
        result["flow_id"], {**user, "token": TOKEN}
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


async def test_reconfigure_keeps_token_and_sets_colours(
    hass: HomeAssistant, kismet: FakeKismet, led: FakeLed
) -> None:
    entry = entry_with_ring()
    await setup(hass, entry)
    sub_id = next(iter(entry.subentries))
    result = await entry.start_subentry_reconfigure_flow(hass, sub_id)
    assert result["type"] is FlowResultType.FORM
    form = {
        "name": "Bedroom",
        "host": HOST,
        "port": 8099,
        "threat_scope": "all",
        "threat_brightness": 50,
        "colour_none": [0, 0, 0],
        "blink_none": False,
        "colour_medium": [255, 150, 0],
        "blink_medium": False,
        "colour_high": [255, 60, 0],
        "blink_high": False,
        "colour_critical": [255, 0, 0],
        "blink_critical": True,
    }
    result = await hass.config_entries.subentries.async_configure(result["flow_id"], form)
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    await hass.async_block_till_done()
    sub = entry.subentries[sub_id]
    assert sub.title == "Bedroom"
    assert sub.data["token"] == TOKEN  # blank token kept the old one
    assert sub.data["colour_none"] == [0, 0, 0]
    assert led.posts[-1] == ((0, 0, 0), False)  # "no incident" is now off


# --- modes and threat ----------------------------------------------------------------


async def test_threat_colours_follow_incidents_with_push_rule(
    hass: HomeAssistant, kismet: FakeKismet, led: FakeLed, frozen: FrozenDateTimeFactory
) -> None:
    entry = entry_with_ring()
    await setup(hass, entry)
    _, light, mode, _ = ids(entry)
    light_id = eid(hass, "light", light)
    assert hass.states.get(eid(hass, "select", mode)).state == "threat"
    assert led.posts[-1] == (GREEN, False)

    # A neighbor's medium incident doesn't count under the push rule.
    await push(hass, kismet, frame(
        "DEAUTHFLOOD", severity=10, transmitter_mac=NEIGHBOR, source_mac=NEIGHBOR
    ))
    assert led.posts[-1] == (GREEN, False)

    # Medium on your network -> amber.
    await push(hass, kismet, frame(
        "DEAUTHFLOOD", severity=10, transmitter_mac="02:00:00:00:00:0a",
        source_mac="02:00:00:00:00:0a", dest_mac=OWN,
    ))
    assert led.posts[-1] == (AMBER, False)
    assert hass.states.get(light_id).attributes["threat_level"] == "medium"

    await push(hass, kismet, frame("APSPOOF", severity=15, transmitter_mac=NEIGHBOR))
    assert led.posts[-1] == (ORANGE, False)

    await push(hass, kismet, frame("WPSBRUTE", severity=20, transmitter_mac=NEIGHBOR))
    assert led.posts[-1] == (RED, True)
    assert hass.states.get(light_id).attributes["blink"] is True


async def test_off_wins_and_bare_turn_on_restores_threat(
    hass: HomeAssistant, kismet: FakeKismet, led: FakeLed, frozen: FrozenDateTimeFactory
) -> None:
    entry = entry_with_ring()
    await setup(hass, entry)
    _, light, mode, _ = ids(entry)
    light_id = eid(hass, "light", light)
    mode_id = eid(hass, "select", mode)

    await hass.services.async_call("light", "turn_off", {"entity_id": light_id}, blocking=True)
    assert hass.states.get(mode_id).state == "off"
    assert hass.states.get(light_id).state == "off"
    assert led.posts[-1] == ((0, 0, 0), False)

    # A critical incident at night leaves the ring dark.
    await push(hass, kismet, frame("WPSBRUTE", severity=20, transmitter_mac=NEIGHBOR))
    assert led.posts[-1] == ((0, 0, 0), False)

    await hass.services.async_call("light", "turn_on", {"entity_id": light_id}, blocking=True)
    assert hass.states.get(mode_id).state == "threat"
    assert led.posts[-1] == (RED, True)

    # The schedule path: select off, then threat.
    await hass.services.async_call(
        "select", "select_option", {"entity_id": mode_id, "option": "off"}, blocking=True
    )
    assert led.posts[-1] == ((0, 0, 0), False)
    await hass.services.async_call(
        "select", "select_option", {"entity_id": mode_id, "option": "threat"}, blocking=True
    )
    assert led.posts[-1] == (RED, True)


async def test_manual_colour_and_brightness(
    hass: HomeAssistant, kismet: FakeKismet, led: FakeLed
) -> None:
    entry = entry_with_ring()
    await setup(hass, entry)
    _, light, mode, _ = ids(entry)
    light_id = eid(hass, "light", light)
    await hass.services.async_call(
        "light",
        "turn_on",
        {"entity_id": light_id, "rgb_color": [0, 0, 255], "brightness": 128},
        blocking=True,
    )
    assert hass.states.get(eid(hass, "select", mode)).state == "manual"
    assert led.posts[-1] == ((0, 0, 128), False)
    state = hass.states.get(light_id)
    assert state.attributes["rgb_color"] == (0, 0, 255)
    assert state.attributes["brightness"] == 128

    # Off, then a bare turn-on goes back to manual with the same colour.
    await hass.services.async_call("light", "turn_off", {"entity_id": light_id}, blocking=True)
    await hass.services.async_call("light", "turn_on", {"entity_id": light_id}, blocking=True)
    assert led.posts[-1] == ((0, 0, 128), False)


async def test_mode_and_colour_survive_reload(
    hass: HomeAssistant, kismet: FakeKismet, led: FakeLed
) -> None:
    entry = entry_with_ring()
    await setup(hass, entry)
    _, light, mode, _ = ids(entry)
    await hass.services.async_call(
        "light", "turn_on",
        {"entity_id": eid(hass, "light", light), "rgb_color": [10, 20, 30], "brightness": 255},
        blocking=True,
    )
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert hass.states.get(eid(hass, "select", mode)).state == "manual"
    assert ring_of(entry).manual_rgb == (10, 20, 30)


# --- syncing and health ------------------------------------------------------------------


async def test_reboot_is_resent_and_capture_down_shows(
    hass: HomeAssistant, kismet: FakeKismet, led: FakeLed
) -> None:
    entry = entry_with_ring()
    await setup(hass, entry)
    _, _, _, capture = ids(entry)
    ring = ring_of(entry)
    posts = len(led.posts)

    await ring.async_refresh()  # in sync: nothing sent
    assert len(led.posts) == posts

    led.reboot()
    led.capture = "down"
    await ring.async_refresh()
    await hass.async_block_till_done()
    assert led.posts[-1] == (GREEN, False)
    assert hass.states.get(eid(hass, "binary_sensor", capture)).state == "on"


class _Collect(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))


async def test_rejected_token_is_unavailable_with_issue_and_never_logged(
    hass: HomeAssistant, kismet: FakeKismet, led: FakeLed
) -> None:
    logs = _Collect()
    root = logging.getLogger()
    root.addHandler(logs)
    old_level = root.level
    root.setLevel(logging.DEBUG)
    entry = entry_with_ring()
    await setup(hass, entry)
    sub_id, light, mode, _ = ids(entry)
    ring = ring_of(entry)

    led.token = OTHER_TOKEN  # rotated on the sensor
    await ring.async_refresh()
    await hass.async_block_till_done()
    assert hass.states.get(eid(hass, "light", light)).state == "unavailable"
    # The mode stays usable, so a schedule keeps working.
    assert hass.states.get(eid(hass, "select", mode)).state == "threat"
    assert ir.async_get(hass).async_get_issue(DOMAIN, f"led_auth_{sub_id}") is not None

    led.token = TOKEN
    await ring.async_refresh()
    await hass.async_block_till_done()
    assert ir.async_get(hass).async_get_issue(DOMAIN, f"led_auth_{sub_id}") is None
    root.removeHandler(logs)
    root.setLevel(old_level)
    text = "\n".join(logs.lines)
    assert "token rejected" in text or "LED ring" in text  # something was logged
    assert TOKEN not in text
    assert OTHER_TOKEN not in text


async def test_unreachable_ring_does_not_block_kismet(
    hass: HomeAssistant, kismet: FakeKismet, led: FakeLed
) -> None:
    led.reachable = False
    entry = entry_with_ring()
    await setup(hass, entry)
    assert entry.state.value == "loaded"
    _, light, _, _ = ids(entry)
    assert hass.states.get(eid(hass, "light", light)).state == "unavailable"


async def test_diagnostics_redact_the_token(
    hass: HomeAssistant, kismet: FakeKismet, led: FakeLed
) -> None:
    entry = entry_with_ring()
    await setup(hass, entry)
    diag = await async_get_config_entry_diagnostics(hass, entry)
    ring = next(iter(diag["led_rings"].values()))
    assert ring["data"]["token"] == "**REDACTED**"
    assert ring["mode"] == "threat"
    assert TOKEN not in repr(diag)


async def test_poll_interval(
    hass: HomeAssistant, kismet: FakeKismet, led: FakeLed, freezer: FrozenDateTimeFactory
) -> None:
    entry = entry_with_ring()
    await setup(hass, entry)
    assert ring_of(entry).update_interval == timedelta(seconds=30)
