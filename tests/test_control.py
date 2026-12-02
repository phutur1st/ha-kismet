"""Admin-key features: channel locks, captures, MAC watch, follow incidents."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from freezegun.api import FrozenDateTimeFactory
from homeassistant.const import STATE_OFF, STATE_ON
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import entity_registry as er
import pytest
from pytest_homeassistant_custom_component.common import (
    MockConfigEntry,
    async_capture_events,
    async_fire_time_changed,
)
from pytest_homeassistant_custom_component.test_util.aiohttp import AiohttpClientMocker

from custom_components.kismet.api import (
    KismetAdminClient,
    KismetCommandError,
    KismetConnectionError,
    valid_label,
)
from custom_components.kismet.const import (
    CONF_ADMIN_KEY,
    CONF_FOLLOW_INCIDENTS,
    CONF_INCIDENT_GAP,
    CONF_REMOVE_ADMIN_KEY,
    DOMAIN,
)
from custom_components.kismet.control import channel_band

from .conftest import ALERT_TS, TEST_ADMIN_KEY, TEST_KEY, TEST_URL, FakeKismet
from .test_alerts import alert_frame, push
from .test_init import eid, setup

FHD_24 = "5fe308bd-0000-0000-0000-000000000003"
FHD_5 = "5fe308bd-0000-0000-0000-000000000004"
ATTACKER = "02:00:00:00:00:66"


async def tick(hass: HomeAssistant, frozen: FrozenDateTimeFactory, seconds: float) -> None:
    frozen.tick(timedelta(seconds=seconds))
    async_fire_time_changed(hass)
    await hass.async_block_till_done()


async def call(hass: HomeAssistant, service: str, data: dict[str, Any], **kw) -> Any:
    result = await hass.services.async_call(DOMAIN, service, data, blocking=True, **kw)
    await hass.async_block_till_done()
    return result


@pytest.mark.parametrize(
    ("channel", "band"),
    [("6", "2.4"), ("14", "2.4"), ("40", "5"), ("153HT40-", "5"), ("0", None), ("x", None)],
)
def test_channel_band(channel: str, band: str | None) -> None:
    assert channel_band(channel) == band


@pytest.mark.parametrize(
    ("label", "ok"),
    [("abc", True), ("a.b-c_1", True), (".x", False), ("x.", False), ("a..b", False),
     ("a/b", False), ("", False), ("x" * 64, True), ("x" * 65, False)],
)
def test_valid_label(label: str, ok: bool) -> None:
    assert valid_label(label) is ok


async def test_admin_client_paths_and_errors(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    """One method per endpoint; the key only travels in the cookie."""
    from homeassistant.helpers.aiohttp_client import async_get_clientsession

    client = KismetAdminClient(async_get_clientsession(hass), TEST_URL, TEST_ADMIN_KEY)
    aioclient_mock.post(f"{TEST_URL}/datasource/by-uuid/{FHD_5}/set_channel.cmd", text="{}")
    aioclient_mock.post(f"{TEST_URL}/datasource/by-uuid/{FHD_5}/set_hop.cmd", text="{}")
    aioclient_mock.post(f"{TEST_URL}/devices/alerts/mac/both/add.cmd", text="ok")
    aioclient_mock.post(
        f"{TEST_URL}/logging/pcapng_ring/snapshot/test-1.cmd",
        text='{"label":"test-1","pre_path":"/data/captures/test-1/pre.pcapng"}',
    )
    await client.set_channel(FHD_5, "40")
    await client.set_hop(FHD_5)
    await client.mac_alert(ATTACKER, "both", add=True)
    snap = await client.snapshot("test-1", 10)
    assert snap["pre_path"].endswith("pre.pcapng")
    calls = [(m, str(u), b) for m, u, b, _ in aioclient_mock.mock_calls]
    assert calls == [
        ("POST", f"{TEST_URL}/datasource/by-uuid/{FHD_5}/set_channel.cmd", {"channel": "40"}),
        ("POST", f"{TEST_URL}/datasource/by-uuid/{FHD_5}/set_hop.cmd", {}),
        ("POST", f"{TEST_URL}/devices/alerts/mac/both/add.cmd", {"mac": ATTACKER}),
        ("POST", f"{TEST_URL}/logging/pcapng_ring/snapshot/test-1.cmd", {"post_seconds": 10}),
    ]
    for _, url, _, headers in aioclient_mock.mock_calls:
        assert TEST_ADMIN_KEY not in str(url)
        assert headers == {"Cookie": f"KISMET={TEST_ADMIN_KEY}"}

    # Bad input never reaches the server.
    for bad in (
        client.set_channel("../../auth/apikey/generate", "1"),
        client.set_channel(FHD_5, "40/../x"),
        client.mac_alert("not-a-mac", "both", add=True),
        client.snapshot("../etc", 5),
    ):
        with pytest.raises(ValueError):
            await bad

    aioclient_mock.clear_requests()
    aioclient_mock.post(
        f"{TEST_URL}/logging/pcapng_ring/snapshot/full.cmd",
        status=507, text='{"error":"insufficient free space"}',
    )
    with pytest.raises(KismetCommandError, match="insufficient free space"):
        await client.snapshot("full", 5)


async def test_without_admin_key_nothing_is_created(
    hass: HomeAssistant, kismet: FakeKismet, config_entry: MockConfigEntry
) -> None:
    await setup(hass, config_entry)
    registry = er.async_get(hass)
    ids = [e.unique_id for e in er.async_entries_for_config_entry(registry, config_entry.entry_id)]
    assert not [i for i in ids if "lock" in i or "capture" in i or "resume_hop" in i]
    with pytest.raises(ServiceValidationError, match="admin key"):
        await call(hass, "lock_channel", {"datasource": "fhd-5", "channel": "40"})
    assert kismet.admin_calls == []


async def test_lock_expires_and_unload_restores(
    hass: HomeAssistant, kismet: FakeKismet, admin_entry: MockConfigEntry,
    frozen: FrozenDateTimeFactory, hass_storage: dict[str, Any],
) -> None:
    await setup(hass, admin_entry)
    lock_eid = eid(hass, "binary_sensor", f"{admin_entry.entry_id}:{FHD_5}:channel_locked")
    assert hass.states.get(lock_eid).state == STATE_OFF

    await call(hass, "lock_channel", {"datasource": "fhd-5", "channel": "40", "duration": 120})
    state = hass.states.get(lock_eid)
    assert state.state == STATE_ON
    assert state.attributes["channel"] == "40"
    assert state.attributes["reason"] == "manual"
    assert kismet.admin_calls == [("set_channel", FHD_5, "40")]
    assert hass_storage[f"{DOMAIN}.{admin_entry.entry_id}.locks"]["data"] == {"locked": [FHD_5]}

    await tick(hass, frozen, 121)
    assert kismet.admin_calls[-1] == ("set_hop", FHD_5)
    assert hass.states.get(lock_eid).state == STATE_OFF

    # A lock still held at unload is released.
    await call(hass, "lock_channel", {"datasource": "fhd-24", "channel": "6"})
    assert await hass.config_entries.async_unload(admin_entry.entry_id)
    await hass.async_block_till_done()
    assert kismet.admin_calls[-1] == ("set_hop", FHD_24)
    assert hass_storage[f"{DOMAIN}.{admin_entry.entry_id}.locks"]["data"] == {"locked": []}


async def test_startup_releases_locks_from_earlier_run(
    hass: HomeAssistant, kismet: FakeKismet, admin_entry: MockConfigEntry,
    hass_storage: dict[str, Any],
) -> None:
    hass_storage[f"{DOMAIN}.{admin_entry.entry_id}.locks"] = {
        "version": 1, "key": f"{DOMAIN}.{admin_entry.entry_id}.locks", "data": {"locked": [FHD_5]},
    }
    await setup(hass, admin_entry)
    assert kismet.admin_calls == [("set_hop", FHD_5)]


async def test_bad_requests_are_refused(
    hass: HomeAssistant, kismet: FakeKismet, admin_entry: MockConfigEntry
) -> None:
    await setup(hass, admin_entry)
    with pytest.raises(HomeAssistantError, match="No Kismet datasource"):
        await call(hass, "lock_channel", {"datasource": "nope", "channel": "40"})
    with pytest.raises(HomeAssistantError, match="not a Wi-Fi channel"):
        await call(hass, "lock_channel", {"datasource": "fhd-5", "channel": "999"})
    with pytest.raises(HomeAssistantError, match="labels"):
        await call(hass, "capture", {"label": "../x"}, return_response=True)
    kismet.admin_error = KismetConnectionError("HTTP 500")
    with pytest.raises(HomeAssistantError, match="refused"):
        await call(hass, "lock_channel", {"datasource": "fhd-5", "channel": "40"})
    assert [c for c in kismet.admin_calls if c[0] == "snapshot"] == []


async def test_capture_service_locks_then_captures(
    hass: HomeAssistant, kismet: FakeKismet, admin_entry: MockConfigEntry,
    frozen: FrozenDateTimeFactory,
) -> None:
    await setup(hass, admin_entry)
    captures = async_capture_events(hass, "kismet_capture")
    result = await call(
        hass, "capture",
        {"label": "test-burst", "post_seconds": 10, "datasource": "fhd-5", "channel": "40"},
        return_response=True,
    )
    assert kismet.admin_calls == [("set_channel", FHD_5, "40"), ("snapshot", "test-burst", 10)]
    assert result["pre_path"] == "/data/captures/test-burst/pre.pcapng"
    assert captures[0].data["label"] == "test-burst"
    last = hass.states.get(eid(hass, "sensor", f"{admin_entry.entry_id}:server:last_capture"))
    assert last.attributes["post_path"] == "/data/captures/test-burst/post.pcapng"

    await call(hass, "watch_mac", {"mac": "02-00-00-00-00-66", "type": "found"})
    await call(hass, "unwatch_mac", {"mac": ATTACKER})
    assert kismet.admin_calls[-2:] == [("watch", ATTACKER, "found"), ("unwatch", ATTACKER, "both")]
    # Unload while the fake is still patched in (the lock is released on unload).
    assert await hass.config_entries.async_unload(admin_entry.entry_id)
    assert kismet.admin_calls[-1] == ("set_hop", FHD_5)


async def test_follow_incident_locks_captures_and_releases(
    hass: HomeAssistant, kismet: FakeKismet, frozen: FrozenDateTimeFactory
) -> None:
    entry = MockConfigEntry(
        domain=DOMAIN, unique_id=TEST_URL,
        data={"url": TEST_URL, "api_key": TEST_KEY, "verify_ssl": True,
              CONF_ADMIN_KEY: TEST_ADMIN_KEY},
        options={CONF_FOLLOW_INCIDENTS: True, CONF_INCIDENT_GAP: 120},
    )
    await setup(hass, entry)
    incidents = async_capture_events(hass, "kismet_incident")

    # Medium from someone else: not followed.
    await push(hass, kismet, alert_frame("APSPOOF", severity=10, hash=1, channel="6"))
    await hass.async_block_till_done()
    assert kismet.admin_calls == []

    await push(hass, kismet, alert_frame(
        "DEAUTHFLOOD", severity=15, hash=2, channel="40", transmitter_mac=ATTACKER
    ))
    await hass.async_block_till_done()
    incident_id = incidents[-1].data["incident_id"]
    assert kismet.admin_calls[0] == ("set_channel", FHD_5, "40")
    assert kismet.admin_calls[1][0] == "snapshot"
    assert kismet.admin_calls[1][1].startswith(incident_id)
    lock = hass.states.get(eid(hass, "binary_sensor", f"{entry.entry_id}:{FHD_5}:channel_locked"))
    assert lock.attributes["reason"] == incident_id

    # More alerts in the same incident: no second lock or capture.
    await push(hass, kismet, alert_frame(
        "DEAUTHFLOOD", severity=20, hash=3, timestamp=ALERT_TS + 1, channel="40",
        transmitter_mac=ATTACKER,
    ))
    await hass.async_block_till_done()
    assert len(kismet.admin_calls) == 2

    # The incident's later events carry the capture label; closing it releases the lock.
    await tick(hass, frozen, 130)
    closed = [e.data for e in incidents if e.data["phase"] == "closed"
              and e.data["incident_id"] == incident_id][0]
    assert closed["capture_label"] == kismet.admin_calls[1][1]
    assert ("set_hop", FHD_5) in kismet.admin_calls


async def test_lock_and_capture_button(
    hass: HomeAssistant, kismet: FakeKismet, admin_entry: MockConfigEntry,
    frozen: FrozenDateTimeFactory,
) -> None:
    await setup(hass, admin_entry)
    button = eid(hass, "button", f"{admin_entry.entry_id}:server:lock_and_capture")

    # No incident: capture only.
    await hass.services.async_call("button", "press", {"entity_id": button}, blocking=True)
    await hass.async_block_till_done()
    assert [c[0] for c in kismet.admin_calls] == ["snapshot"]

    await push(hass, kismet, alert_frame("CHANCHANGE", severity=5, hash=9, channel="6"))
    await hass.services.async_call("button", "press", {"entity_id": button}, blocking=True)
    await hass.async_block_till_done()
    assert kismet.admin_calls[1] == ("set_channel", FHD_24, "6")
    assert kismet.admin_calls[2][0] == "snapshot"

    resume = eid(hass, "button", f"{admin_entry.entry_id}:{FHD_24}:resume_hop")
    await hass.services.async_call("button", "press", {"entity_id": resume}, blocking=True)
    await hass.async_block_till_done()
    assert kismet.admin_calls[-1] == ("set_hop", FHD_24)


async def test_options_admin_key(
    hass: HomeAssistant, kismet: FakeKismet, config_entry: MockConfigEntry
) -> None:
    """The admin key is checked, kept in data (not options) and never prefilled."""
    await setup(hass, config_entry)
    base = {"scan_interval": 30, "active_window": 300, "min_severity": "medium",
            "source_down_grace": 120, "incident_gap": 300, "location_margin": 6}

    kismet.admin_key_ok = False
    result = await hass.config_entries.options.async_init(config_entry.entry_id)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {**base, CONF_ADMIN_KEY: "readonly-key"}
    )
    assert result["errors"] == {CONF_ADMIN_KEY: "not_admin_key"}

    kismet.admin_key_ok = True
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {**base, CONF_ADMIN_KEY: TEST_ADMIN_KEY}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    assert config_entry.data[CONF_ADMIN_KEY] == TEST_ADMIN_KEY
    assert CONF_ADMIN_KEY not in config_entry.options
    assert config_entry.runtime_data.control is not None

    # Not prefilled; empty keeps it; the remove box removes it.
    result = await hass.config_entries.options.async_init(config_entry.entry_id)
    for key in result["data_schema"].schema:
        if key == CONF_ADMIN_KEY:
            assert key.default is vol_undefined()
    result = await hass.config_entries.options.async_configure(result["flow_id"], base)
    await hass.async_block_till_done()
    assert config_entry.data[CONF_ADMIN_KEY] == TEST_ADMIN_KEY

    result = await hass.config_entries.options.async_init(config_entry.entry_id)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {**base, CONF_REMOVE_ADMIN_KEY: True}
    )
    await hass.async_block_till_done()
    assert CONF_ADMIN_KEY not in config_entry.data
    assert config_entry.runtime_data.control is None


def vol_undefined() -> Any:
    import voluptuous as vol

    return vol.UNDEFINED


async def test_follow_matches_push_rule(
    hass: HomeAssistant, kismet: FakeKismet, frozen: FrozenDateTimeFactory
) -> None:
    """Medium on your own network is followed from its first alert, like the push."""
    own = "90:41:B2:E6:07:5F"
    entry = MockConfigEntry(
        domain=DOMAIN, unique_id=TEST_URL,
        data={"url": TEST_URL, "api_key": TEST_KEY, "verify_ssl": True,
              CONF_ADMIN_KEY: TEST_ADMIN_KEY},
        options={CONF_FOLLOW_INCIDENTS: True, "own_bssids": [own]},
    )
    await setup(hass, entry)
    # Low on your network: no.
    await push(hass, kismet, alert_frame(
        "NOCLIENTMFP", severity=5, hash=1, channel="40", transmitter_mac=ATTACKER, dest_mac=own
    ))
    await hass.async_block_till_done()
    assert kismet.admin_calls == []
    # Medium on your network from the first alert: followed.
    await push(hass, kismet, alert_frame(
        "BCASTDISCON", severity=10, hash=2, channel="40", transmitter_mac=own, source_mac=own
    ))
    await hass.async_block_till_done()
    assert kismet.admin_calls[0] == ("set_channel", FHD_5, "40")
    assert kismet.admin_calls[1][0] == "snapshot"
    assert await hass.config_entries.async_unload(entry.entry_id)


async def test_capture_for_a_named_incident(
    hass: HomeAssistant, kismet: FakeKismet, admin_entry: MockConfigEntry,
    frozen: FrozenDateTimeFactory,
) -> None:
    """A notification's button follows its own incident, not the newest one."""
    await setup(hass, admin_entry)
    incidents = async_capture_events(hass, "kismet_incident")
    await push(hass, kismet, alert_frame(
        "DEAUTHFLOOD", severity=10, hash=1, channel="6", transmitter_mac=ATTACKER
    ))
    first = incidents[-1].data["incident_id"]
    await push(hass, kismet, alert_frame(
        "DEAUTHFLOOD", severity=10, hash=2, timestamp=ALERT_TS + 1, channel="40"
    ))
    result = await call(hass, "capture", {"incident_id": first}, return_response=True)
    assert kismet.admin_calls[0] == ("set_channel", FHD_24, "6")
    assert result["incident_id"] == first
    assert result["label"].startswith(first)

    # A closed (unknown) incident: capture only, labelled with its id.
    result = await call(hass, "capture", {"incident_id": "gone-123"}, return_response=True)
    assert kismet.admin_calls[-1][0] == "snapshot"
    assert result["label"].startswith("gone-123")
    assert [c[0] for c in kismet.admin_calls].count("set_channel") == 1

    with pytest.raises(ServiceValidationError):
        await call(hass, "capture", {"incident_id": first, "label": "x"}, return_response=True)
    assert await hass.config_entries.async_unload(admin_entry.entry_id)


async def test_capture_copies_transmitter_traffic_into_media(
    hass: HomeAssistant, kismet: FakeKismet, admin_entry: MockConfigEntry,
    frozen: FrozenDateTimeFactory, tmp_path,
) -> None:
    """With an incident, its transmitters' live pcap lands in media/kismet/<label>/."""
    hass.config.media_dirs = {"local": str(tmp_path)}
    key = "4202770D00000000_020000000066"
    kismet.devices[ATTACKER] = [
        {"kismet.device.base.phyname": "IEEE802.11", "kismet.device.base.key": key}
    ]
    kismet.pcap_chunks[key] = [b"\x0a\x0d\x0d\x0a", b"packets"]
    # An old copy past the retention is pruned on the next capture.
    old = tmp_path / "kismet" / "old-capture"
    old.mkdir(parents=True)
    import os
    os.utime(old, (0, 0))

    await setup(hass, admin_entry)
    incidents = async_capture_events(hass, "kismet_incident")
    await push(hass, kismet, alert_frame(
        "DEAUTHFLOOD", severity=15, hash=1, channel="40", transmitter_mac=ATTACKER
    ))
    incident_id = incidents[-1].data["incident_id"]
    result = await call(hass, "capture", {"incident_id": incident_id, "post_seconds": 5},
                        return_response=True)

    assert ("stream", key, 5) in kismet.admin_calls
    copy = tmp_path / "kismet" / result["label"] / "020000000066.pcapng"
    assert result["ha_files"] == [str(copy)]
    assert copy.read_bytes() == b"\x0a\x0d\x0d\x0apackets"
    assert not old.exists()

    # A transmitter Kismet has no device for, or no traffic: no file, capture still fine.
    result = await call(hass, "capture", {"mac": ["02:00:00:00:00:77"], "label": "nothing"},
                        return_response=True)
    assert result["ha_files"] == []
    assert result["pre_path"].endswith("nothing/pre.pcapng")
    assert await hass.config_entries.async_unload(admin_entry.entry_id)


async def test_last_capture_survives_restart(
    hass: HomeAssistant, kismet: FakeKismet, admin_entry: MockConfigEntry
) -> None:
    """The Last capture sensor comes back after a restart with its files."""
    from homeassistant.core import State
    from pytest_homeassistant_custom_component.common import mock_restore_cache

    admin_entry.add_to_hass(hass)
    registry = er.async_get(hass)
    entity = registry.async_get_or_create(
        "sensor", DOMAIN, f"{admin_entry.entry_id}:server:last_capture",
        config_entry=admin_entry,
    )
    mock_restore_cache(hass, [State(entity.entity_id, "2026-12-02T15:06:24+00:00", {
        "label": "ha-033-share-test",
        "pre_path": "/data/captures/ha-033-share-test/pre.pcapng",
        "ha_files": ["/media/kismet/ha-033-share-test/9041b2e6075f.pcapng"],
        "friendly_name": "ignored",
    })])
    assert await hass.config_entries.async_setup(admin_entry.entry_id)
    await hass.async_block_till_done()
    state = hass.states.get(entity.entity_id)
    assert state.state == "2026-12-02T15:06:24+00:00"
    assert state.attributes["label"] == "ha-033-share-test"
    assert state.attributes["ha_files"] == ["/media/kismet/ha-033-share-test/9041b2e6075f.pcapng"]
    assert admin_entry.runtime_data.control.last_capture["label"] == "ha-033-share-test"
    assert await hass.config_entries.async_unload(admin_entry.entry_id)
