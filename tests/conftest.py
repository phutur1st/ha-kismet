"""Fixtures for Kismet tests. No test talks to a real server; keys are fake."""

from __future__ import annotations

import asyncio
from collections.abc import Generator
import copy
from datetime import UTC, datetime
import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import aiohttp
from freezegun.api import FrozenDateTimeFactory
import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.kismet.const import DOMAIN

FIXTURES = Path(__file__).parent / "fixtures"
TEST_URL = "http://192.0.2.10:2501"
TEST_KEY = "test-readonly-key"
ALERT_TS = 1764590400.123456
NOW = datetime.fromtimestamp(ALERT_TS + 1, tz=UTC)


def load_fixture(name: str) -> Any:
    """Load a JSON fixture."""
    return json.loads((FIXTURES / name).read_text())


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    """Enable custom integrations in every test."""
    return


class FakeMessage:
    """Minimal aiohttp.WSMessage stand-in."""

    def __init__(self, type_: aiohttp.WSMsgType, data: Any = None) -> None:
        self.type = type_
        self.data = data


class FakeWebSocket:
    """Websocket fed from a queue. Put None to end the stream (server close)."""

    def __init__(self) -> None:
        self.queue: asyncio.Queue[FakeMessage | None] = asyncio.Queue()
        self.sent: list[Any] = []
        self.closed = False

    async def send_json(self, data: Any) -> None:
        self.sent.append(data)

    def feed(self, data: Any) -> None:
        self.queue.put_nowait(FakeMessage(aiohttp.WSMsgType.TEXT, json.dumps(data)))

    def end(self) -> None:
        self.queue.put_nowait(None)

    def exception(self) -> None:
        return None

    async def close(self) -> None:
        self.closed = True

    def __aiter__(self) -> FakeWebSocket:
        return self

    async def __anext__(self) -> FakeMessage:
        if self.closed:
            raise StopAsyncIteration
        msg = await self.queue.get()
        if msg is None:
            raise StopAsyncIteration
        return msg


class FakeKismet:
    """State behind the patched KismetClient methods."""

    def __init__(self) -> None:
        self.status = load_fixture("status.json")
        self.sources = load_fixture("all_sources.json")
        self.definitions = load_fixture("alert_definitions.json")
        self.backlog: list[dict[str, Any]] = []
        self.devices: dict[str, list[dict[str, Any]]] = {}
        self.device_lookups: list[str] = []
        self.device_error: Exception | None = None
        self.admin = False
        # Admin-key calls (0.3.0): ("set_channel", uuid, channel), ("set_hop", uuid), ...
        self.admin_key_ok = True
        self.admin_calls: list[tuple] = []
        self.admin_error: Exception | None = None
        self.snapshot_delay = 0.0
        # Snapshot folders on the server; delete_snapshot returns False when missing.
        self.saved: set[str] = set()
        # Readonly device pcap streams: key -> chunks; ("stream", key, seconds) calls.
        self.pcap_chunks: dict[str, list[bytes]] = {}
        self.sockets: list[FakeWebSocket] = []
        self.ws_errors: list[Exception] = []
        self.status_error: Exception | None = None
        self.connected = asyncio.Event()

    def source(self, name: str) -> dict[str, Any]:
        return next(s for s in self.sources if s["kismet.datasource.name"] == name)

    async def get_status(self) -> dict[str, Any]:
        if self.status_error:
            raise self.status_error
        return copy.deepcopy(self.status)

    async def get_sources(self) -> list[dict[str, Any]]:
        if self.status_error:
            raise self.status_error
        return copy.deepcopy(self.sources)

    async def get_alert_definitions(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self.definitions)

    async def get_alerts_since(self, ts: float) -> list[dict[str, Any]]:
        return [a for a in self.backlog if a["kismet.alert.timestamp"] > ts]

    async def get_devices_by_mac(self, mac: str) -> list[dict[str, Any]]:
        self.device_lookups.append(mac)
        if self.device_error:
            raise self.device_error
        return copy.deepcopy(self.devices.get(mac, []))

    async def is_admin_key(self) -> bool:
        return self.admin

    async def admin_is_admin_key(self) -> bool:
        return self.admin_key_ok

    def _admin(self, *call: Any) -> None:
        self.admin_calls.append(call)
        if self.admin_error:
            raise self.admin_error

    async def set_channel(self, uuid: str, channel: str) -> None:
        self._admin("set_channel", uuid, channel)

    async def set_hop(self, uuid: str) -> None:
        self._admin("set_hop", uuid)

    async def mac_alert(self, mac: str, kind: str, *, add: bool) -> None:
        self._admin("watch" if add else "unwatch", mac, kind)

    async def snapshot(self, label: str, post_seconds: int) -> dict[str, Any]:
        self._admin("snapshot", label, post_seconds)
        if self.snapshot_delay:
            await asyncio.sleep(self.snapshot_delay)
        self.saved.add(label)
        base = f"/data/captures/{label}"
        return {"label": label, "pre_path": f"{base}/pre.pcapng", "post_path": f"{base}/post.pcapng"}

    async def delete_snapshot(self, label: str) -> bool:
        self._admin("delete", label)
        if label not in self.saved:
            return False
        self.saved.discard(label)
        return True

    async def stream_device_pcap(
        self, key: str, seconds: float, sink: Any, *, max_bytes: int
    ) -> int:
        self.admin_calls.append(("stream", key, seconds))
        written = 0
        for chunk in self.pcap_chunks.get(key, []):
            await sink(chunk)
            written += len(chunk)
        return written

    async def ws_connect(self, heartbeat: float) -> FakeWebSocket:
        if self.ws_errors:
            raise self.ws_errors.pop(0)
        ws = FakeWebSocket()
        self.sockets.append(ws)
        self.connected.set()
        return ws

    @property
    def ws(self) -> FakeWebSocket:
        return self.sockets[-1]


@pytest.fixture
def kismet() -> Generator[FakeKismet]:
    """Patch KismetClient network methods with an in-memory fake."""
    fake = FakeKismet()
    target = "custom_components.kismet.api.KismetClient"
    admin = "custom_components.kismet.api.KismetAdminClient"
    with (
        patch(f"{admin}.is_admin_key", side_effect=fake.admin_is_admin_key),
        patch(f"{admin}.set_channel", side_effect=fake.set_channel),
        patch(f"{admin}.set_hop", side_effect=fake.set_hop),
        patch(f"{admin}.mac_alert", side_effect=fake.mac_alert),
        patch(f"{admin}.snapshot", side_effect=fake.snapshot),
        patch(f"{admin}.delete_snapshot", side_effect=fake.delete_snapshot),
        patch(f"{target}.get_status", side_effect=fake.get_status),
        patch(f"{target}.get_sources", side_effect=fake.get_sources),
        patch(
            f"{target}.get_alert_definitions", side_effect=fake.get_alert_definitions
        ),
        patch(f"{target}.get_alerts_since", side_effect=fake.get_alerts_since),
        patch(f"{target}.get_devices_by_mac", side_effect=fake.get_devices_by_mac),
        patch(f"{target}.stream_device_pcap", side_effect=fake.stream_device_pcap),
        patch(f"{target}.is_admin_key", side_effect=fake.is_admin_key),
        patch(f"{target}.ws_connect", side_effect=fake.ws_connect),
        patch(
            "custom_components.kismet.eventstream.random.uniform", return_value=1.0
        ),
    ):
        yield fake


@pytest.fixture
def config_entry() -> MockConfigEntry:
    """A Kismet config entry."""
    return MockConfigEntry(
        domain=DOMAIN,
        title="Kismet",
        unique_id=TEST_URL,
        data={"url": TEST_URL, "api_key": TEST_KEY, "verify_ssl": True},
        options={},
    )


TEST_ADMIN_KEY = "test-admin-key"


@pytest.fixture
def admin_entry() -> MockConfigEntry:
    """A Kismet config entry with an admin key."""
    return MockConfigEntry(
        domain=DOMAIN,
        title="Kismet",
        unique_id=TEST_URL,
        data={
            "url": TEST_URL,
            "api_key": TEST_KEY,
            "verify_ssl": True,
            "admin_key": TEST_ADMIN_KEY,
        },
        options={},
    )


@pytest.fixture
def mock_setup_entry() -> Generator[AsyncMock]:
    """Skip real setup in config flow tests."""
    with patch(
        "custom_components.kismet.async_setup_entry", return_value=True
    ) as mock:
        yield mock


@pytest.fixture
def frozen(freezer: FrozenDateTimeFactory) -> FrozenDateTimeFactory:
    """Clock one second after ALERT_TS."""
    freezer.move_to(NOW)
    return freezer
