"""Setup, coordinator, device grouping, repairs and diagnostics tests."""

from __future__ import annotations

from datetime import timedelta

from freezegun.api import FrozenDateTimeFactory
from homeassistant.config_entries import SOURCE_REAUTH, ConfigEntryState
from homeassistant.const import STATE_OFF, STATE_ON, STATE_UNAVAILABLE
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr, entity_registry as er, issue_registry as ir
from pytest_homeassistant_custom_component.common import MockConfigEntry
from pytest_homeassistant_custom_component.components.diagnostics import (
    get_diagnostics_for_config_entry,
)

from custom_components.kismet.api import KismetAuthError, KismetConnectionError
from custom_components.kismet.const import (
    CONF_EXPECTED_SOURCES,
    CONF_SOURCE_GRACE,
    DOMAIN,
)
from custom_components.kismet.coordinator import issue_id_for

from .conftest import TEST_KEY, FakeKismet

U = "5fe308bd-0000-0000-0000-0000000000"


def eid(hass: HomeAssistant, platform: str, unique_id: str) -> str:
    """Entity id for a unique id."""
    entity_id = er.async_get(hass).async_get_entity_id(platform, DOMAIN, unique_id)
    assert entity_id, unique_id
    return entity_id


async def setup(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()


async def poll(
    hass: HomeAssistant, entry: MockConfigEntry, freezer: FrozenDateTimeFactory
) -> None:
    """Advance the clock past one interval and run a coordinator refresh."""
    freezer.tick(timedelta(seconds=31))
    await entry.runtime_data.coordinator.async_refresh()
    await hass.async_block_till_done()


async def test_setup_unload(
    hass: HomeAssistant, kismet: FakeKismet, config_entry: MockConfigEntry
) -> None:
    """Setup loads, subscribes to ALERT and unload closes the websocket."""
    await setup(hass, config_entry)
    assert config_entry.state is ConfigEntryState.LOADED
    assert kismet.ws.sent == [{"SUBSCRIBE": "ALERT"}]
    stream = config_entry.runtime_data.stream
    assert stream.connected

    assert await hass.config_entries.async_unload(config_entry.entry_id)
    await hass.async_block_till_done()
    assert config_entry.state is ConfigEntryState.NOT_LOADED
    assert kismet.ws.closed
    assert stream._task is None


async def test_setup_retry_when_unreachable(
    hass: HomeAssistant, kismet: FakeKismet, config_entry: MockConfigEntry
) -> None:
    """Unreachable server → setup retry."""
    kismet.status_error = KismetConnectionError("down")
    config_entry.add_to_hass(hass)
    await hass.config_entries.async_setup(config_entry.entry_id)
    assert config_entry.state is ConfigEntryState.SETUP_RETRY


async def test_setup_auth_failure_starts_reauth(
    hass: HomeAssistant, kismet: FakeKismet, config_entry: MockConfigEntry
) -> None:
    """A rejected key → reauth flow."""
    kismet.status_error = KismetAuthError("401")
    config_entry.add_to_hass(hass)
    await hass.config_entries.async_setup(config_entry.entry_id)
    await hass.async_block_till_done()
    assert config_entry.state is ConfigEntryState.SETUP_ERROR
    flows = hass.config_entries.flow.async_progress()
    assert [f["context"]["source"] for f in flows] == [SOURCE_REAUTH]


async def test_devices_grouped_by_host(
    hass: HomeAssistant, kismet: FakeKismet, config_entry: MockConfigEntry
) -> None:
    """One device per remote host, named from the source names, plus the server."""
    await setup(hass, config_entry)
    devices = dr.async_entries_for_config_entry(
        dr.async_get(hass), config_entry.entry_id
    )
    names = sorted(d.name for d in devices)
    assert names == ["Kismet", "fhd", "fhd2", "u6l"]

    server = next(d for d in devices if d.name == "Kismet")
    assert server.sw_version == "2026-10-R1"
    u6l = next(d for d in devices if d.name == "u6l")
    assert u6l.via_device_id == server.id
    assert (DOMAIN, f"{config_entry.entry_id}:host:192.0.2.11") in u6l.identifiers

    ent_reg = er.async_get(hass)
    running = ent_reg.async_get(eid(hass, "binary_sensor", f"{config_entry.entry_id}:{U}01:running"))
    assert running.device_id == u6l.id


async def test_entity_states(
    hass: HomeAssistant, kismet: FakeKismet, config_entry: MockConfigEntry
) -> None:
    """Server and per-source entity states."""
    await setup(hass, config_entry)
    e = config_entry.entry_id

    assert hass.states.get(eid(hass, "sensor", f"{e}:server:devices")).state == "412"
    started = hass.states.get(eid(hass, "sensor", f"{e}:server:started"))
    assert started.state.startswith("2025-11-30T")
    assert hass.states.get(eid(hass, "sensor", f"{e}:server:alert_rate")).state == "0"
    assert hass.states.get(eid(hass, "binary_sensor", f"{e}:server:eventbus")).state == STATE_ON

    assert hass.states.get(eid(hass, "binary_sensor", f"{e}:{U}01:running")).state == STATE_ON
    # 60 one-second samples of 2 packets.
    assert hass.states.get(eid(hass, "sensor", f"{e}:{U}01:packets")).state == "120.0"
    packets = er.async_get(hass).async_get(eid(hass, "sensor", f"{e}:{U}01:packets"))
    assert packets.options["sensor"]["suggested_display_precision"] == 0
    assert hass.states.get(eid(hass, "sensor", f"{e}:{U}01:channel")).state == "hopping"
    assert hass.states.get(eid(hass, "sensor", f"{e}:{U}02:channel")).state == "36"
    assert hass.states.get(eid(hass, "sensor", f"{e}:{U}01:last_error")).state == "none"
    # fhd2-24 has no packets_rrd yet: unknown on the first poll.
    assert hass.states.get(eid(hass, "sensor", f"{e}:{U}05:packets")).state == "unknown"


async def test_packet_rate_fallback_and_source_errors(
    hass: HomeAssistant,
    kismet: FakeKismet,
    config_entry: MockConfigEntry,
    freezer: FrozenDateTimeFactory,
) -> None:
    """Without an RRD the rate comes from the packet counter delta."""
    await setup(hass, config_entry)
    e = config_entry.entry_id

    kismet.source("fhd2-24")["kismet.datasource.num_packets"] += 300
    src = kismet.source("u6l-5")
    src["kismet.datasource.error"] = 1
    src["kismet.datasource.running"] = 0
    src["kismet.datasource.error_reason"] = "Remote capture disconnected"
    src["kismet.datasource.remote_ip"] = "WS: n/a"

    await poll(hass, config_entry, freezer)

    assert hass.states.get(eid(hass, "sensor", f"{e}:{U}05:packets")).state == "580.6"
    assert hass.states.get(eid(hass, "binary_sensor", f"{e}:{U}02:running")).state == STATE_OFF
    assert (
        hass.states.get(eid(hass, "sensor", f"{e}:{U}02:last_error")).state
        == "Remote capture disconnected"
    )
    # Remembered on its old host even though remote_ip is gone.
    assert config_entry.runtime_data.coordinator.data.host_of[f"{U}02"] == "192.0.2.11"


async def test_server_unreachable_marks_unavailable(
    hass: HomeAssistant,
    kismet: FakeKismet,
    config_entry: MockConfigEntry,
    freezer: FrozenDateTimeFactory,
) -> None:
    """A failed poll makes polled entities unavailable."""
    await setup(hass, config_entry)
    e = config_entry.entry_id
    kismet.status_error = KismetConnectionError("down")
    await poll(hass, config_entry, freezer)
    assert hass.states.get(eid(hass, "sensor", f"{e}:server:devices")).state == STATE_UNAVAILABLE
    assert hass.states.get(eid(hass, "binary_sensor", f"{e}:{U}01:running")).state == STATE_UNAVAILABLE


async def test_new_source_added_dynamically(
    hass: HomeAssistant,
    kismet: FakeKismet,
    config_entry: MockConfigEntry,
    freezer: FrozenDateTimeFactory,
) -> None:
    """A source that appears later gets entities and joins its host device."""
    await setup(hass, config_entry)
    new = dict(kismet.source("u6l-5"))
    new["kismet.datasource.name"] = "u6l-6"
    new["kismet.datasource.uuid"] = f"{U}07"
    kismet.sources.append(new)
    await poll(hass, config_entry, freezer)
    state = hass.states.get(eid(hass, "binary_sensor", f"{config_entry.entry_id}:{U}07:running"))
    assert state.state == STATE_ON


async def test_repairs_for_expected_source(
    hass: HomeAssistant,
    kismet: FakeKismet,
    freezer: FrozenDateTimeFactory,
) -> None:
    """An expected source down past the grace period raises an issue, which clears."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        unique_id="http://192.0.2.10:2501",
        data={"url": "http://192.0.2.10:2501", "api_key": TEST_KEY, "verify_ssl": True},
        options={CONF_EXPECTED_SOURCES: ["fhd-5", "gone-24"], CONF_SOURCE_GRACE: 60},
    )
    await setup(hass, entry)
    issues = ir.async_get(hass)
    fhd5 = issue_id_for(entry.entry_id, "fhd-5")
    gone = issue_id_for(entry.entry_id, "gone-24")
    # Missing source, but still within grace.
    assert issues.async_get_issue(DOMAIN, gone) is None

    kismet.source("fhd-5")["kismet.datasource.running"] = 0
    kismet.source("fhd-5")["kismet.datasource.error_reason"] = "Remote capture disconnected"
    for _ in range(3):
        await poll(hass, entry, freezer)

    issue = issues.async_get_issue(DOMAIN, fhd5)
    assert issue is not None
    assert issue.translation_key == "source_down"
    assert issue.translation_placeholders == {
        "name": "fhd-5",
        "reason": "Remote capture disconnected",
    }
    assert issues.async_get_issue(DOMAIN, gone).translation_placeholders["reason"] == (
        "not connected to the server"
    )

    kismet.source("fhd-5")["kismet.datasource.running"] = 1
    await poll(hass, entry, freezer)
    assert issues.async_get_issue(DOMAIN, fhd5) is None

    # Dropping the name from the options clears the remaining issue.
    hass.config_entries.async_update_entry(entry, options={CONF_EXPECTED_SOURCES: []})
    await hass.async_block_till_done()
    assert issues.async_get_issue(DOMAIN, gone) is None


async def test_diagnostics_redacts_key(
    hass: HomeAssistant, hass_client, kismet: FakeKismet, config_entry: MockConfigEntry
) -> None:
    """The API key never appears in diagnostics."""
    await setup(hass, config_entry)
    diag = await get_diagnostics_for_config_entry(hass, hass_client, config_entry)
    assert diag["entry"]["data"]["api_key"] == "**REDACTED**"
    assert TEST_KEY not in str(diag)
    assert diag["status"]["kismet.system.version"] == "2026-10-R1"
    assert sorted(h["label"] for h in diag["hosts"].values()) == ["fhd", "fhd2", "u6l"]
    assert "kismet.datasource.packets_rrd" not in diag["sources"][0]
    assert diag["eventbus"]["connected"] is True
