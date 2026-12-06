"""ESP32-C5 jamming detector, through rf-jamwatch's detector API.

The board (ESP-WiFi-Jam-Detector on an ESP32-C5) sits on USB next to the Kismet server,
where rf-jamwatch reads it and raises Kismet alerts. jamwatch also serves the board's
state and forwards commands on a Bearer-token API (kismet-wids, stack/README.md, "Home
Assistant"); this polls it and sends the commands. The token is never logged or shown.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta
import logging
from typing import Any

import aiohttp
from homeassistant.config_entries import ConfigSubentry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import device_registry as dr, issue_registry as ir
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)

SUBENTRY_DETECTOR = "jam_detector"
CONF_DETECTOR_HOST = "host"
CONF_DETECTOR_PORT = "port"
CONF_DETECTOR_TOKEN = "token"
DEFAULT_DETECTOR_PORT = 2502
DETECTOR_PATH = "/api/detector"
DETECTOR_POLL = timedelta(seconds=10)  # the board reports every 10 s
DETECTOR_TIMEOUT = 10
COMMAND_TIMEOUT = 15  # jamwatch waits up to 5 s for the board's ack

# Band ids as the board names them, and the key used in unique ids.
BANDS = {"2.4": "2.4 GHz", "5": "5 GHz"}
BAND_KEYS = {"2.4": "24", "5": "5"}
STATES = ["learning", "normal", "suspect", "alarm", "off"]
KINDS = ["none", "wideband", "swept", "narrowband", "pulsed"]
EVENT_TYPES = ["learning", "normal", "suspect", "alarm"]
# The scan setting is a bit mask: 1 = 2.4 GHz, 2 = 5 GHz.
SCAN_OPTIONS = {"both": 3, "band_24": 1, "band_5": 2}
# Settings with nothing to act on without a screen and buzzer.
HEADLESS_ONLY_SCREEN = frozenset({"brightness"})


class DetectorError(Exception):
    """The detector API failed. Messages never contain the token."""


class DetectorAuthError(DetectorError):
    """401: the token was rejected."""


class DetectorNoTokenError(DetectorError):
    """503 on the state: jamwatch has no API_TOKEN set."""


class DetectorConnectionError(DetectorError):
    """Could not reach jamwatch."""


class DetectorCommandError(DetectorError):
    """jamwatch or the board refused a command; the message is theirs."""


@dataclass(slots=True)
class DetectorState:
    """GET /api/detector."""

    connected: bool
    device: dict[str, Any]
    uptime_s: float | None
    params: list[dict[str, Any]]
    settings: dict[str, Any]
    bands: dict[str, dict[str, Any]]
    events: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_json(cls, data: Any) -> DetectorState:
        if not isinstance(data, dict) or not isinstance(data.get("bands"), dict):
            raise DetectorError("unexpected reply from the detector API")
        params = [
            p
            for p in data.get("params") or []
            if isinstance(p, dict)
            and isinstance(p.get("k"), str)
            and all(isinstance(p.get(f), int) for f in ("min", "max"))
        ]
        uptime = data.get("uptime_s")
        return cls(
            connected=bool(data.get("connected")),
            device=data.get("device") if isinstance(data.get("device"), dict) else {},
            uptime_s=float(uptime) if isinstance(uptime, int | float) else None,
            params=params,
            settings=data.get("settings") if isinstance(data.get("settings"), dict) else {},
            bands={
                str(k): v for k, v in data["bands"].items() if k in BANDS and isinstance(v, dict)
            },
            events=[
                e
                for e in data.get("events") or []
                if isinstance(e, dict) and isinstance(e.get("seq"), int)
            ],
        )

    @property
    def model(self) -> str | None:
        return self.device.get("model")

    @property
    def headless(self) -> bool:
        return "headless" in str(self.model or "").lower()

    def band(self, band: str) -> dict[str, Any]:
        return self.bands.get(band) or {}

    def band_state(self, band: str) -> str | None:
        """learning / normal / suspect / alarm, ``off`` when not scanned, None unknown."""
        rec = self.band(band)
        if not self.connected or not rec:
            return None
        if rec.get("scan") is False:
            return "off"
        state = rec.get("state")
        return state if state in STATES else None


class DetectorClient:
    """jamwatch's detector API."""

    def __init__(
        self, session: aiohttp.ClientSession, host: str, port: int, token: str
    ) -> None:
        self._session = session
        self.host = host
        self.url = f"http://{host}:{port}{DETECTOR_PATH}"
        self._token = token

    async def _request(
        self, method: str, path: str = "", body: dict | None = None, limit_s: float = DETECTOR_TIMEOUT
    ) -> tuple[int, Any]:
        try:
            async with self._session.request(
                method,
                self.url + path,
                json=body,
                headers={"Authorization": f"Bearer {self._token}"},
                timeout=aiohttp.ClientTimeout(total=limit_s),
            ) as resp:
                if resp.status == 401:
                    raise DetectorAuthError(f"{self.host}: token rejected")
                try:
                    data = await resp.json(content_type=None)
                except ValueError:
                    data = None
                return resp.status, data
        except DetectorError:
            raise
        except (aiohttp.ClientError, TimeoutError) as err:
            raise DetectorConnectionError(f"{self.host}: {type(err).__name__}") from err

    async def get(self) -> DetectorState:
        status, data = await self._request("GET")
        if status == 503:
            raise DetectorNoTokenError(f"{self.host}: no API_TOKEN set on jamwatch")
        if status == 404:
            raise DetectorError(f"{self.host}: jamwatch has no ESP32-C5 detector (SOURCE)")
        if status != 200:
            raise DetectorError(f"{self.host}: detector API answered HTTP {status}")
        return DetectorState.from_json(data)

    async def command(self, body: dict[str, Any]) -> None:
        status, data = await self._request("POST", "/command", body, COMMAND_TIMEOUT)
        if status == 200 and isinstance(data, dict) and data.get("ok"):
            return
        err = data.get("err") if isinstance(data, dict) else None
        raise DetectorCommandError(str(err or f"HTTP {status}"))


class JamDetector(DataUpdateCoordinator[DetectorState]):
    """One detector (a config subentry), polled through jamwatch."""

    def __init__(
        self,
        hass: HomeAssistant,
        entry_id: str,
        subentry: ConfigSubentry,
        client: DetectorClient | None = None,
    ) -> None:
        data = subentry.data
        super().__init__(
            hass,
            _LOGGER,
            name=f"Kismet jamming detector {subentry.title}",
            update_interval=DETECTOR_POLL,
            config_entry=None,
        )
        self.entry_id = entry_id
        self.subentry_id = subentry.subentry_id
        self.title = subentry.title
        self.client = client or DetectorClient(
            async_get_clientsession(hass),
            str(data[CONF_DETECTOR_HOST]),
            int(data.get(CONF_DETECTOR_PORT, DEFAULT_DETECTOR_PORT)),
            str(data[CONF_DETECTOR_TOKEN]),
        )
        self.host = self.client.host
        # State changes since the last poll, for the event entities.
        self.new_events: list[dict[str, Any]] = []
        self._last_seq: int | None = None
        self._issue = False

    @property
    def device_identifier(self) -> tuple[str, str]:
        return (DOMAIN, f"{self.entry_id}:jam:{self.subentry_id}")

    async def _async_update_data(self) -> DetectorState:
        try:
            state = await self.client.get()
        except (DetectorAuthError, DetectorNoTokenError) as err:
            self._auth_failed(err)
            raise UpdateFailed(str(err)) from err
        except DetectorError as err:
            raise UpdateFailed(str(err)) from err
        self._auth_ok()
        self.new_events = self._take_events(state.events)
        self._update_device(state)
        return state

    def _take_events(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Events not seen before. The first poll only notes where the list ends."""
        top = max((e["seq"] for e in events), default=0)
        last = self._last_seq
        self._last_seq = top
        if last is None:
            return []
        if top < last:  # jamwatch restarted and counts from 1 again
            last = 0
        return sorted((e for e in events if e["seq"] > last), key=lambda e: e["seq"])

    def _update_device(self, state: DetectorState) -> None:
        reg = dr.async_get(self.hass)
        device = reg.async_get_device_by_identifier(self.device_identifier, self.entry_id)
        if device is None:
            return
        fields = {
            "model": state.model,
            "sw_version": state.device.get("fw"),
            "serial_number": state.device.get("id"),
        }
        changes = {k: v for k, v in fields.items() if v and getattr(device, k) != v}
        if changes:
            reg.async_update_device(device.id, **changes)

    def _auth_failed(self, err: DetectorError) -> None:
        if self._issue:
            return
        self._issue = True
        ir.async_create_issue(
            self.hass,
            DOMAIN,
            f"detector_auth_{self.subentry_id}",
            is_fixable=False,
            severity=ir.IssueSeverity.ERROR,
            translation_key=(
                "detector_token_rejected"
                if isinstance(err, DetectorAuthError)
                else "detector_no_token"
            ),
            translation_placeholders={"name": self.title, "host": self.host},
        )

    def _auth_ok(self) -> None:
        if self._issue:
            self._issue = False
            ir.async_delete_issue(self.hass, DOMAIN, f"detector_auth_{self.subentry_id}")

    async def async_command(self, body: dict[str, Any]) -> None:
        """Send a command, then refresh so the entities show the board's answer."""
        try:
            await self.client.command(body)
        except DetectorError as err:
            raise HomeAssistantError(f"Jamming detector {self.title}: {err}") from err
        await self.async_refresh()

    async def async_set(self, key: str, value: int | bool) -> None:
        await self.async_command({"c": "set", "k": key, "v": value})

    def diagnostics(self) -> dict[str, Any]:
        state = self.data
        return {
            "title": self.title,
            "host": self.host,
            "last_update_success": self.last_update_success,
            "detector": (
                {
                    "connected": state.connected,
                    "device": state.device,
                    "uptime_s": state.uptime_s,
                    "settings": state.settings,
                    "bands": state.bands,
                    "events": state.events[-10:],
                }
                if state
                else None
            ),
        }


async def async_validate_detector(
    hass: HomeAssistant,
    host: str,
    port: int,
    token: str,
    *,
    client_factory: Callable[..., DetectorClient] = DetectorClient,
) -> DetectorState:
    """One GET, for the subentry flow. Raises a DetectorError subclass."""
    client = client_factory(async_get_clientsession(hass), host, port, token)
    return await client.get()
