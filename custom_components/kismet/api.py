"""Minimal async client for the Kismet REST and eventbus API.

Endpoint paths and field names are checked against kismet-2026-10-R1; see docs/design.md.
The API key is only ever sent in the ``KISMET`` cookie header, never in a URL.
"""

from __future__ import annotations

import asyncio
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
]
PATH_EVENTBUS = "/eventbus/events.ws"


class KismetError(Exception):
    """Base error."""


class KismetConnectionError(KismetError):
    """Server unreachable or returned an unexpected response."""


class KismetAuthError(KismetError):
    """The API key was rejected (HTTP 401/403)."""


class KismetNotKismetError(KismetError):
    """The server answered but does not look like Kismet."""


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
