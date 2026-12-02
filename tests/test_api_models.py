"""Client and model unit tests."""

from __future__ import annotations

from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession
import pytest
from pytest_homeassistant_custom_component.test_util.aiohttp import AiohttpClientMocker

from custom_components.kismet.api import (
    KismetAuthError,
    KismetClient,
    KismetConnectionError,
    KismetNotKismetError,
    normalize_url,
)
from custom_components.kismet.models import (
    Datasource,
    KismetAlert,
    common_label,
    device_channel,
    group_sources,
    parse_remote_ip,
)

from .conftest import TEST_KEY, TEST_URL, load_fixture


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("192.0.2.10", "http://192.0.2.10:2501"),
        ("http://192.0.2.10:2501/", "http://192.0.2.10:2501"),
        ("HTTPS://kismet.example", "https://kismet.example:443"),
        ("https://proxy.example/kismet/", "https://proxy.example:443/kismet"),
        ("http://[2001:db8::1]:2501", "http://[2001:db8::1]:2501"),
    ],
)
def test_normalize_url(raw: str, expected: str) -> None:
    assert normalize_url(raw) == expected


@pytest.mark.parametrize("raw", ["ftp://192.0.2.10", "http://"])
def test_normalize_url_invalid(raw: str) -> None:
    with pytest.raises(ValueError):
        normalize_url(raw)


async def test_client_sends_cookie_only(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    """The key travels in the KISMET cookie and never in the URL."""
    aioclient_mock.get(f"{TEST_URL}/system/status.json", json=load_fixture("status.json"))
    client = KismetClient(async_get_clientsession(hass), TEST_URL, TEST_KEY)
    status = await client.get_status()
    assert status["kismet.system.version"] == "2026-10-R1"
    _, url, _, headers = aioclient_mock.mock_calls[0]
    assert TEST_KEY not in str(url)
    assert headers == {"Cookie": f"KISMET={TEST_KEY}"}
    assert client.ws_url == "ws://192.0.2.10:2501/eventbus/events.ws"


@pytest.mark.parametrize(
    ("kwargs", "error"),
    [
        ({"status": 401}, KismetAuthError),
        ({"status": 403}, KismetAuthError),
        ({"status": 500}, KismetConnectionError),
        ({"text": "<html>"}, KismetNotKismetError),
        ({"json": {"something": "else"}}, KismetNotKismetError),
        ({"exc": TimeoutError()}, KismetConnectionError),
    ],
)
async def test_client_errors(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker, kwargs, error
) -> None:
    aioclient_mock.get(f"{TEST_URL}/system/status.json", **kwargs)
    client = KismetClient(async_get_clientsession(hass), TEST_URL, TEST_KEY)
    with pytest.raises(error):
        await client.get_status()


async def test_is_admin_key(hass: HomeAssistant, aioclient_mock: AiohttpClientMocker) -> None:
    aioclient_mock.get(f"{TEST_URL}/session/check_login", status=401)
    client = KismetClient(async_get_clientsession(hass), TEST_URL, TEST_KEY)
    assert await client.is_admin_key() is False
    aioclient_mock.clear_requests()
    aioclient_mock.get(f"{TEST_URL}/session/check_login", text="Login valid\n")
    assert await client.is_admin_key() is True


async def test_alerts_since_path(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    aioclient_mock.get(f"{TEST_URL}/alerts/last-time/1764590400.500000/alerts.json", json=[])
    client = KismetClient(async_get_clientsession(hass), TEST_URL, TEST_KEY)
    assert await client.get_alerts_since(1764590400.5) == []


@pytest.mark.parametrize(
    ("raw", "ip"),
    [
        ("WS 192.0.2.11", "192.0.2.11"),
        ("192.0.2.12", "192.0.2.12"),
        ("WS 2001:db8::5", "2001:db8::5"),
        ("PID 4242", None),
        ("WS: n/a", None),
        ("", None),
        (None, None),
    ],
)
def test_parse_remote_ip(raw, ip) -> None:
    assert parse_remote_ip(raw) == ip


@pytest.mark.parametrize(
    ("names", "label"),
    [
        (["u6l-24", "u6l-5"], "u6l"),
        (["fhd-24", "fhd-5"], "fhd"),
        (["fhd2-24", "fhd2-5"], "fhd2"),
        (["sensor_a_24"], "sensor_a"),
        (["alpha", "beta"], None),
        (["roof", "roof-5"], "roof"),
    ],
)
def test_common_label(names, label) -> None:
    assert common_label(names) == label


def _sources() -> dict[str, Datasource]:
    return {
        s["kismet.datasource.uuid"]: Datasource.from_json(s)
        for s in load_fixture("all_sources.json")
    }


def test_group_sources_and_memory() -> None:
    """Groups by IP; a source that lost its IP stays on its host."""
    known: dict[str, str] = {}
    sources = _sources()
    hosts, host_of = group_sources(sources, known)
    assert sorted(h.label for h in hosts.values()) == ["fhd", "fhd2", "u6l"]
    assert hosts["192.0.2.11"].source_uuids == [
        "5fe308bd-0000-0000-0000-000000000001",
        "5fe308bd-0000-0000-0000-000000000002",
    ]

    raw = load_fixture("all_sources.json")
    raw[1]["kismet.datasource.remote_ip"] = "WS: n/a"
    sources = {s["kismet.datasource.uuid"]: Datasource.from_json(s) for s in raw}
    hosts, host_of = group_sources(sources, known)
    assert host_of["5fe308bd-0000-0000-0000-000000000002"] == "192.0.2.11"


def test_group_cold_start_down_source() -> None:
    """With no memory, a down source joins the host whose sources share its stem."""
    raw = load_fixture("all_sources.json")
    raw[3]["kismet.datasource.remote_ip"] = "WS: n/a"  # fhd-5
    raw[5]["kismet.datasource.remote_ip"] = "WS: n/a"  # fhd2-5
    raw[4]["kismet.datasource.remote_ip"] = "WS: n/a"  # fhd2-24: whole host down
    sources = {s["kismet.datasource.uuid"]: Datasource.from_json(s) for s in raw}
    hosts, host_of = group_sources(sources, {})
    assert host_of["5fe308bd-0000-0000-0000-000000000004"] == "192.0.2.12"
    assert host_of["5fe308bd-0000-0000-0000-000000000005"] == "name:fhd2"
    assert host_of["5fe308bd-0000-0000-0000-000000000006"] == "name:fhd2"
    assert hosts["name:fhd2"].label == "fhd2"


def test_alert_null_macs_and_frequency() -> None:
    alert = KismetAlert.from_json(load_fixture("eventbus_alert.json")["ALERT"])
    assert alert.other_mac is None
    assert alert.frequency_mhz == 2437.0
    assert alert.time.isoformat() == "2025-12-01T12:00:00.123456+00:00"


@pytest.mark.parametrize(("raw", "channel"), [("0", None), (0, None), ("", None), ("11", "11"), (6, "6")])
def test_alert_channel_zero_is_none(raw, channel) -> None:
    data = load_fixture("eventbus_alert.json")["ALERT"]
    data["kismet.alert.channel"] = raw
    assert KismetAlert.from_json(data).channel == channel


async def test_devices_by_mac_posts_fields(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    mac = "02:00:00:00:00:AA"
    aioclient_mock.post(f"{TEST_URL}/devices/by-mac/{mac}/devices.json", json=[{"a": 1}, 5])
    client = KismetClient(async_get_clientsession(hass), TEST_URL, TEST_KEY)
    assert await client.get_devices_by_mac(mac) == [{"a": 1}]
    method, _, body, headers = aioclient_mock.mock_calls[0]
    assert method == "POST"
    assert "kismet.device.base.channel" in body["fields"]
    assert headers == {"Cookie": f"KISMET={TEST_KEY}"}


def test_device_channel_picks_latest_wifi() -> None:
    devices = [
        {"kismet.device.base.phyname": "Bluetooth", "kismet.device.base.channel": "FHSS",
         "kismet.device.base.last_time": 300},
        {"kismet.device.base.phyname": "IEEE802.11", "kismet.device.base.channel": "0",
         "kismet.device.base.last_time": 200},
        {"kismet.device.base.phyname": "IEEE802.11", "kismet.device.base.channel": "36",
         "kismet.device.base.frequency": 5180000, "kismet.device.base.last_time": 50},
        {"kismet.device.base.phyname": "IEEE802.11", "kismet.device.base.channel": "149",
         "kismet.device.base.frequency": 5745000, "kismet.device.base.last_time": 100},
    ]
    assert device_channel(devices) == ("149", 5745.0)
    assert device_channel([]) is None


async def test_device_pcap_stream(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    """Readonly stream: cookie only, written through the sink, bad keys refused."""
    key = "4202770D00000000_020000000066"
    aioclient_mock.get(
        f"{TEST_URL}/devices/pcap/by-key/{key}/packets.pcapng", content=b"pcapng-bytes"
    )
    client = KismetClient(async_get_clientsession(hass), TEST_URL, TEST_KEY)
    got: list[bytes] = []

    async def sink(chunk: bytes) -> None:
        got.append(chunk)

    assert await client.stream_device_pcap(key, 5, sink, max_bytes=1000) == 12
    assert b"".join(got) == b"pcapng-bytes"
    _, _, _, headers = aioclient_mock.mock_calls[0]
    assert headers == {"Cookie": f"KISMET={TEST_KEY}"}
    with pytest.raises(ValueError):
        await client.stream_device_pcap("../../auth", 5, sink, max_bytes=1000)


async def test_delete_snapshot_tells_missing_from_unsupported() -> None:
    """404 with Kismet's JSON error: already gone. 404 HTML page: no such route."""
    from unittest.mock import AsyncMock, patch

    from custom_components.kismet.api import KismetAdminClient, KismetCommandError

    client = KismetAdminClient(AsyncMock(), "http://kismet.invalid:2501", "fake-key")
    with patch.object(KismetAdminClient, "_command", AsyncMock(return_value="{}")) as cmd:
        assert await client.delete_snapshot("cap-1") is True
    assert cmd.await_args.args[0] == "/logging/pcapng_ring/delete/cap-1.cmd"

    missing = KismetCommandError("HTTP 404", status=404, body='{"error": "no such snapshot"}')
    with patch.object(KismetAdminClient, "_command", AsyncMock(side_effect=missing)):
        assert await client.delete_snapshot("cap-1") is False

    page = KismetCommandError("HTTP 404", status=404, body="<html>404 Not Found</html>")
    with (
        patch.object(KismetAdminClient, "_command", AsyncMock(side_effect=page)),
        pytest.raises(KismetCommandError),
    ):
        await client.delete_snapshot("cap-1")

    with pytest.raises(ValueError):
        await client.delete_snapshot("../etc")
