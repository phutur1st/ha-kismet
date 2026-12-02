"""Minimal async client for the Kismet REST and eventbus API.

Endpoint paths and field names are checked against kismet-2026-10-R1; see docs/design.md.
The API key is only ever sent in the ``KISMET`` cookie header, never in a URL.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
import json
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import aiohttp

REQUEST_TIMEOUT = 15

PATH_STATUS = "/system/status.json"
PATH_SOURCES = "/datasource/all_sources.json"
PATH_ALERT_DEFINITIONS = "/alerts/definitions.json"
PATH_ALERTS_SINCE = "/alerts/last-time/{ts}/alerts.json"
PATH_CHECK_LOGIN = "/session/check_login"
PATH_DEVICES_BY_MAC = "/devices/by-mac/{mac}/devices.json"
DEVICE_FIELDS = [
    "kismet.device.base.phyname",
    "kismet.device.base.channel",
    "kismet.device.base.frequency",
    "kismet.device.base.last_time",
    # Per-datasource signal, for rough location.
    "kismet.device.base.seenby",
    # Device key, for the readonly per-device pcap stream.
    "kismet.device.base.key",
]
PATH_DEVICE_PCAP = "/devices/pcap/by-key/{key}/packets.pcapng"
_DEVICE_KEY = re.compile(r"^[0-9A-Fa-f]{16}_[0-9A-Fa-f]{12}$")
STREAM_CHUNK = 64 * 1024
PATH_EVENTBUS = "/eventbus/events.ws"

# Admin-role endpoints (0.3.0). KismetAdminClient has one method per path and nothing
# generic, so the admin key can't be used for anything else from this code.
PATH_SET_CHANNEL = "/datasource/by-uuid/{uuid}/set_channel.cmd"
PATH_SET_HOP = "/datasource/by-uuid/{uuid}/set_hop.cmd"
PATH_MAC_ALERT = "/devices/alerts/mac/{kind}/{op}.cmd"
PATH_SNAPSHOT = "/logging/pcapng_ring/snapshot/{label}.cmd"
# Not in upstream Kismet: added by the patch in phutur1st/compose hlos/kismet/patches.
PATH_DELETE_SNAPSHOT = "/logging/pcapng_ring/delete/{label}.cmd"
MAC_ALERT_KINDS = ("found", "lost", "both")
# The snapshot call returns only after its post window (at most 60 s).
SNAPSHOT_EXTRA_TIMEOUT = 30

_UUID = re.compile(r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$")
_CHANNEL = re.compile(r"^[0-9A-Za-z+-]{1,16}$")
_MAC = re.compile(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")
_LABEL = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,62}[A-Za-z0-9_-]$|^[A-Za-z0-9_-]$")


def valid_label(label: str) -> bool:
    """Kismet's snapshot label rules: [A-Za-z0-9_.-], 1-64 chars, no leading/trailing dot or '..'."""
    return bool(_LABEL.match(label)) and ".." not in label


class KismetError(Exception):
    """Base error."""


class KismetConnectionError(KismetError):
    """Server unreachable or returned an unexpected response."""


class KismetAuthError(KismetError):
    """The API key was rejected (HTTP 401/403)."""


class KismetNotKismetError(KismetError):
    """The server answered but does not look like Kismet."""


class KismetCommandError(KismetError):
    """Kismet refused an admin command (HTTP 4xx/5xx with a reason)."""

    def __init__(self, message: str, *, status: int | None = None, body: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.body = body


def normalize_url(url: str) -> str:
    """Return scheme://host:port without a trailing path."""
    url = url.strip()
    if "://" not in url:
        url = f"http://{url}"
    parts = urlsplit(url)
    if not parts.hostname:
        raise ValueError("missing host")
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("unsupported scheme")
    host = parts.hostname
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    port = parts.port or (2501 if scheme == "http" else 443)
    path = parts.path.rstrip("/")
    return urlunsplit((scheme, f"{host}:{port}", path, "", ""))


class KismetClient:
    """Thin wrapper around an aiohttp session."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        url: str,
        api_key: str,
        *,
        verify_ssl: bool = True,
    ) -> None:
        self._session = session
        self.url = normalize_url(url)
        self._api_key = api_key
        self._ssl: bool | None = None if verify_ssl else False

    @property
    def _headers(self) -> dict[str, str]:
        return {"Cookie": f"KISMET={self._api_key}"}

    @property
    def ws_url(self) -> str:
        """Websocket URL of the eventbus."""
        base = self.url.replace("https://", "wss://", 1).replace("http://", "ws://", 1)
        return f"{base}{PATH_EVENTBUS}"

    async def _get(
        self, path: str, *, want_json: bool = True, body: dict[str, Any] | None = None
    ) -> Any:
        """GET ``path``, or POST ``body`` as JSON (Kismet's field-filter form)."""
        try:
            async with asyncio.timeout(REQUEST_TIMEOUT):
                resp = await self._session.request(
                    "GET" if body is None else "POST",
                    f"{self.url}{path}",
                    headers=self._headers,
                    json=body,
                    ssl=self._ssl,
                    allow_redirects=False,
                )
                async with resp:
                    if resp.status in (401, 403):
                        raise KismetAuthError(f"HTTP {resp.status}")
                    if resp.status != 200:
                        raise KismetConnectionError(f"HTTP {resp.status} for {path}")
                    if not want_json:
                        return await resp.text()
                    try:
                        return await resp.json(content_type=None)
                    except ValueError as err:
                        raise KismetNotKismetError(f"invalid JSON from {path}") from err
        except TimeoutError as err:
            raise KismetConnectionError(f"timeout on {path}") from err
        except aiohttp.ClientError as err:
            raise KismetConnectionError(str(err)) from err

    async def get_status(self) -> dict[str, Any]:
        """Return /system/status.json."""
        data = await self._get(PATH_STATUS)
        if not isinstance(data, dict) or "kismet.system.version" not in data:
            raise KismetNotKismetError("status response lacks kismet.system.version")
        return data

    async def get_sources(self) -> list[dict[str, Any]]:
        """Return /datasource/all_sources.json."""
        data = await self._get(PATH_SOURCES)
        if not isinstance(data, list):
            raise KismetNotKismetError("all_sources is not a list")
        return data

    async def get_alert_definitions(self) -> list[dict[str, Any]]:
        """Return /alerts/definitions.json."""
        data = await self._get(PATH_ALERT_DEFINITIONS)
        if not isinstance(data, list):
            raise KismetNotKismetError("alert definitions is not a list")
        return data

    async def get_alerts_since(self, timestamp: float) -> list[dict[str, Any]]:
        """Return alerts in the server backlog newer than ``timestamp``."""
        data = await self._get(PATH_ALERTS_SINCE.format(ts=f"{timestamp:.6f}"))
        if not isinstance(data, list):
            raise KismetNotKismetError("alerts is not a list")
        return data

    async def get_devices_by_mac(self, mac: str) -> list[dict[str, Any]]:
        """Return the devices with this MAC (one per phy), with only a few fields."""
        data = await self._get(
            PATH_DEVICES_BY_MAC.format(mac=mac), body={"fields": DEVICE_FIELDS}
        )
        if not isinstance(data, list):
            raise KismetNotKismetError("devices by-mac is not a list")
        return [d for d in data if isinstance(d, dict)]

    async def stream_device_pcap(
        self,
        key: str,
        seconds: float,
        sink: Callable[[bytes], Awaitable[None]],
        *,
        max_bytes: int,
    ) -> int:
        """Stream a device's live packets as pcapng into ``sink`` for ``seconds``.

        Readonly. The stream never ends by itself; it stops at the deadline or at
        ``max_bytes``. Returns the number of bytes written.
        """
        if not _DEVICE_KEY.match(key):
            raise ValueError("bad device key")
        written = 0
        try:
            async with asyncio.timeout(seconds):
                resp = await self._session.get(
                    f"{self.url}{PATH_DEVICE_PCAP.format(key=key)}",
                    headers=self._headers,
                    ssl=self._ssl,
                    allow_redirects=False,
                )
                async with resp:
                    if resp.status in (401, 403):
                        raise KismetAuthError(f"HTTP {resp.status}")
                    if resp.status != 200:
                        raise KismetConnectionError(f"HTTP {resp.status} for device pcap")
                    async for chunk in resp.content.iter_chunked(STREAM_CHUNK):
                        await sink(chunk)
                        written += len(chunk)
                        if written >= max_bytes:
                            break
        except TimeoutError:
            pass  # the capture window ended
        except aiohttp.ClientError as err:
            raise KismetConnectionError(str(err)) from err
        return written

    async def is_admin_key(self) -> bool:
        """Return True if the key has the Kismet admin role."""
        try:
            await self._get(PATH_CHECK_LOGIN, want_json=False)
        except KismetAuthError:
            return False
        return True

    async def ws_connect(self, heartbeat: float) -> aiohttp.ClientWebSocketResponse:
        """Open the eventbus websocket."""
        try:
            return await self._session.ws_connect(
                self.ws_url,
                headers=self._headers,
                ssl=self._ssl,
                heartbeat=heartbeat,
                timeout=aiohttp.ClientWSTimeout(ws_close=10),
            )
        except aiohttp.WSServerHandshakeError as err:
            if err.status in (401, 403):
                raise KismetAuthError(f"HTTP {err.status}") from err
            raise KismetConnectionError(f"handshake HTTP {err.status}") from err
        except (aiohttp.ClientError, TimeoutError) as err:
            raise KismetConnectionError(str(err)) from err


class KismetAdminClient(KismetClient):
    """The admin-role calls used for channel control and captures."""

    async def _command(
        self, path: str, body: dict[str, Any], *, limit: float = REQUEST_TIMEOUT
    ) -> str:
        try:
            async with asyncio.timeout(limit):
                resp = await self._session.post(
                    f"{self.url}{path}",
                    headers=self._headers,
                    json=body,
                    ssl=self._ssl,
                    allow_redirects=False,
                )
                async with resp:
                    text = await resp.text()
                    if resp.status in (401, 403):
                        raise KismetAuthError(f"HTTP {resp.status}")
                    if resp.status != 200:
                        raise KismetCommandError(
                            f"HTTP {resp.status}: {text.strip()[:200]}",
                            status=resp.status,
                            body=text[:2000],
                        )
                    return text
        except TimeoutError as err:
            raise KismetConnectionError(f"timeout on {path}") from err
        except aiohttp.ClientError as err:
            raise KismetConnectionError(str(err)) from err

    async def set_channel(self, uuid: str, channel: str) -> None:
        """Lock a datasource on one channel."""
        if not _UUID.match(uuid) or not _CHANNEL.match(channel):
            raise ValueError("bad datasource uuid or channel")
        await self._command(PATH_SET_CHANNEL.format(uuid=uuid), {"channel": channel})

    async def set_hop(self, uuid: str) -> None:
        """Resume hopping on the datasource's existing channel list."""
        if not _UUID.match(uuid):
            raise ValueError("bad datasource uuid")
        await self._command(PATH_SET_HOP.format(uuid=uuid), {})

    async def mac_alert(self, mac: str, kind: str, *, add: bool) -> None:
        """Add or remove a MAC on Kismet's found/lost watch list (runtime only)."""
        if not _MAC.match(mac) or kind not in MAC_ALERT_KINDS:
            raise ValueError("bad MAC or watch type")
        path = PATH_MAC_ALERT.format(kind=kind, op="add" if add else "remove")
        await self._command(path, {"mac": mac})

    async def snapshot(self, label: str, post_seconds: int) -> dict[str, Any]:
        """Save the packet ring plus the next ``post_seconds`` to pcapng on the server."""
        if not valid_label(label):
            raise ValueError("bad snapshot label")
        text = await self._command(
            PATH_SNAPSHOT.format(label=label),
            {"post_seconds": int(post_seconds)},
            limit=post_seconds + SNAPSHOT_EXTRA_TIMEOUT,
        )
        try:
            data = json.loads(text)
        except ValueError as err:
            raise KismetNotKismetError("snapshot response is not JSON") from err
        if not isinstance(data, dict):
            raise KismetNotKismetError("snapshot response is not an object")
        return data

    async def delete_snapshot(self, label: str) -> bool:
        """Delete a saved snapshot folder on the server. False if it no longer exists.

        Raises KismetCommandError with status 404 and no JSON body when this Kismet
        doesn't have the delete route (an unpatched build).
        """
        if not valid_label(label):
            raise ValueError("bad snapshot label")
        try:
            await self._command(PATH_DELETE_SNAPSHOT.format(label=label), {})
        except KismetCommandError as err:
            if err.status == 404 and _is_json_object(err.body):
                return False
            raise
        return True


def _is_json_object(text: str) -> bool:
    try:
        return isinstance(json.loads(text), dict)
    except ValueError:
        return False
