"""FlexHD LED rings: the sensor's colour endpoint, and the mode and threat logic.

Each ring is an "LED ring" config subentry of the Kismet entry (host, port, token). The
sensor serves ``http://<host>:8099/cgi-bin/led`` with ``Authorization: Bearer <token>``:
GET returns ``{"r","g","b","blink","capture"}`` (r/g/b/blink are what HA last set, even
while the sensor blinks blue for a capture fault) and POST ``{"r","g","b","blink"}`` sets
them. The colour lives in /tmp on the sensor, so HA re-sends it when GET differs.

Modes: ``off`` keeps the ring dark and nothing but you turns it back on; ``manual`` shows
the light entity's colour; ``threat`` follows the worst open incident. The token is never
logged, put in an exception, an attribute or diagnostics.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
import logging
from typing import Any

import aiohttp
from homeassistant.config_entries import ConfigSubentry
from homeassistant.core import CALLBACK_TYPE, HomeAssistant, callback
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .alerts import AlertHub, Incident
from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)

LED_PATH = "/cgi-bin/led"
DEFAULT_LED_PORT = 8099
LED_POLL = timedelta(seconds=30)
LED_TIMEOUT = 10

SUBENTRY_LED = "led_ring"
CONF_LED_HOST = "host"
CONF_LED_PORT = "port"
CONF_LED_TOKEN = "token"
CONF_THREAT_SCOPE = "threat_scope"
CONF_THREAT_BRIGHTNESS = "threat_brightness"

MODE_OFF = "off"
MODE_MANUAL = "manual"
MODE_THREAT = "threat"
MODES = [MODE_OFF, MODE_MANUAL, MODE_THREAT]

# Which open incidents set the threat colour.
SCOPE_PUSH = "push"  # same rule as the push automation (default)
SCOPE_ALL = "all"
SCOPE_OWN = "own"
SCOPES = [SCOPE_PUSH, SCOPE_ALL, SCOPE_OWN]

LEVEL_NONE = "none"
LEVEL_MEDIUM = "medium"  # low and medium
LEVEL_HIGH = "high"
LEVEL_CRITICAL = "critical"
LEVELS = [LEVEL_NONE, LEVEL_MEDIUM, LEVEL_HIGH, LEVEL_CRITICAL]

# level: ((r, g, b), blink)
DEFAULT_THREAT_COLOURS: dict[str, tuple[tuple[int, int, int], bool]] = {
    LEVEL_NONE: ((0, 40, 0), False),
    LEVEL_MEDIUM: ((255, 150, 0), False),
    LEVEL_HIGH: ((255, 60, 0), False),
    LEVEL_CRITICAL: ((255, 0, 0), True),
}
DEFAULT_THREAT_BRIGHTNESS = 100  # percent
DEFAULT_MANUAL_RGB = (255, 255, 255)
DEFAULT_MANUAL_BRIGHTNESS = 128

STORE_VERSION = 1


def colour_key(level: str) -> str:
    return f"colour_{level}"


def blink_key(level: str) -> str:
    return f"blink_{level}"


class LedError(Exception):
    """The LED endpoint failed. Messages never contain the token."""


class LedAuthError(LedError):
    """401: the token was rejected."""


class LedNoTokenError(LedError):
    """503: the sensor has no token configured."""


class LedConnectionError(LedError):
    """Could not reach the sensor."""


@dataclass(frozen=True, slots=True)
class LedState:
    """What the sensor reports: the colour HA last set, and its capture health."""

    rgb: tuple[int, int, int]
    blink: bool
    capture: str  # ok | down | unknown

    @classmethod
    def from_json(cls, data: Any) -> LedState:
        if not isinstance(data, dict):
            raise LedError("unexpected reply from the LED endpoint")
        try:
            rgb = (int(data["r"]), int(data["g"]), int(data["b"]))
        except (KeyError, TypeError, ValueError) as err:
            raise LedError("unexpected reply from the LED endpoint") from err
        capture = str(data.get("capture") or "unknown")
        return cls(rgb=rgb, blink=bool(data.get("blink")), capture=capture)


class LedClient:
    """The sensor's LED endpoint."""

    def __init__(
        self, session: aiohttp.ClientSession, host: str, port: int, token: str
    ) -> None:
        self._session = session
        self.host = host
        self.url = f"http://{host}:{port}{LED_PATH}"
        self._token = token

    async def _request(self, method: str, body: dict | None = None) -> LedState:
        headers = {"Authorization": f"Bearer {self._token}"}
        try:
            async with self._session.request(
                method,
                self.url,
                json=body,
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=LED_TIMEOUT),
            ) as resp:
                if resp.status == 401:
                    raise LedAuthError(f"{self.host}: token rejected")
                if resp.status == 503:
                    raise LedNoTokenError(f"{self.host}: no LED token set on the sensor")
                if resp.status != 200:
                    raise LedError(f"{self.host}: LED endpoint answered HTTP {resp.status}")
                data = await resp.json(content_type=None)
        except LedError:
            raise
        except (aiohttp.ClientError, TimeoutError, ValueError) as err:
            raise LedConnectionError(f"{self.host}: {type(err).__name__}") from err
        return LedState.from_json(data)

    async def get(self) -> LedState:
        return await self._request("GET")

    async def set(self, rgb: tuple[int, int, int], blink: bool) -> LedState:
        r, g, b = (max(0, min(255, int(v))) for v in rgb)
        return await self._request("POST", {"r": r, "g": g, "b": b, "blink": bool(blink)})


def scale(rgb: tuple[int, int, int], brightness: int) -> tuple[int, int, int]:
    """Scale a colour by brightness 0-255 (the sensor only knows r/g/b)."""
    return tuple(round(c * brightness / 255) for c in rgb)  # type: ignore[return-value]


def incident_counts(incident: Incident, scope: str) -> bool:
    """Whether an open incident sets the threat colour."""
    if scope == SCOPE_ALL:
        return True
    if scope == SCOPE_OWN:
        return incident.own_network
    # Push rule: high or critical anywhere, medium on your network.
    level = incident.severity_level
    return level >= 15 or (incident.own_network and level >= 10)


def threat_level(incidents: list[Incident], scope: str) -> str:
    """Worst level among the open incidents that count."""
    worst = max((i.severity_level for i in incidents if incident_counts(i, scope)), default=0)
    if worst >= 20:
        return LEVEL_CRITICAL
    if worst >= 15:
        return LEVEL_HIGH
    if worst >= 5:
        return LEVEL_MEDIUM
    return LEVEL_NONE


@dataclass(slots=True)
class LedSettings:
    """A ring's threat colours, from its subentry data."""

    scope: str
    brightness_pct: int
    colours: dict[str, tuple[tuple[int, int, int], bool]]

    @classmethod
    def from_data(cls, data: dict[str, Any]) -> LedSettings:
        colours = {}
        for level, (rgb, blink) in DEFAULT_THREAT_COLOURS.items():
            value = data.get(colour_key(level))
            colour = (
                tuple(int(v) for v in value)
                if isinstance(value, list | tuple) and len(value) == 3
                else rgb
            )
            colours[level] = (colour, bool(data.get(blink_key(level), blink)))
        return cls(
            scope=str(data.get(CONF_THREAT_SCOPE, SCOPE_PUSH)),
            brightness_pct=int(data.get(CONF_THREAT_BRIGHTNESS, DEFAULT_THREAT_BRIGHTNESS)),
            colours=colours,  # type: ignore[arg-type]
        )


class LedRing(DataUpdateCoordinator[LedState]):
    """One FlexHD ring: what HA wants it to show, kept in sync with the sensor."""

    def __init__(
        self,
        hass: HomeAssistant,
        entry_id: str,
        subentry: ConfigSubentry,
        hub: AlertHub,
        client: LedClient | None = None,
    ) -> None:
        data = subentry.data
        super().__init__(
            hass,
            _LOGGER,
            name=f"Kismet LED ring {subentry.title}",
            update_interval=LED_POLL,
            config_entry=None,
        )
        self.entry_id = entry_id
        self.subentry_id = subentry.subentry_id
        self.title = subentry.title
        self.hub = hub
        self.settings = LedSettings.from_data(dict(data))
        self.client = client or LedClient(
            async_get_clientsession(hass),
            str(data[CONF_LED_HOST]),
            int(data.get(CONF_LED_PORT, DEFAULT_LED_PORT)),
            str(data[CONF_LED_TOKEN]),
        )
        self.host = self.client.host
        self.mode = MODE_THREAT
        self.last_on_mode = MODE_THREAT
        self.manual_rgb: tuple[int, int, int] = DEFAULT_MANUAL_RGB
        self.manual_brightness = DEFAULT_MANUAL_BRIGHTNESS
        self.last_sent: tuple[tuple[int, int, int], bool] | None = None
        self._store: Store[dict[str, Any]] = Store(
            hass, STORE_VERSION, f"{DOMAIN}.led.{self.subentry_id}"
        )
        self._lock = asyncio.Lock()
        self._unsubs: list[CALLBACK_TYPE] = []
        self._shown: tuple[tuple[int, int, int], bool] | None = None
        self._issue = False

    # --- what the ring should show -----------------------------------------------------

    @property
    def level(self) -> str:
        return threat_level(self.hub.open_incidents(), self.settings.scope)

    def threat_colour(self) -> tuple[tuple[int, int, int], bool]:
        """The current threat colour at full brightness, and whether it blinks."""
        return self.settings.colours[self.level]

    @property
    def threat_brightness(self) -> int:
        return round(255 * max(0, min(100, self.settings.brightness_pct)) / 100)

    def target(self) -> tuple[tuple[int, int, int], bool]:
        """What the sensor should store now: (rgb, blink)."""
        if self.mode == MODE_OFF:
            return (0, 0, 0), False
        if self.mode == MODE_MANUAL:
            return scale(self.manual_rgb, self.manual_brightness), False
        rgb, blink = self.threat_colour()
        return scale(rgb, self.threat_brightness), blink

    # --- changes from the entities -----------------------------------------------------

    async def async_set_mode(self, mode: str) -> None:
        if mode not in MODES:
            raise ValueError(mode)
        self.mode = mode
        if mode != MODE_OFF:
            self.last_on_mode = mode
        await self._changed()

    async def async_turn_on(
        self, rgb: tuple[int, int, int] | None = None, brightness: int | None = None
    ) -> None:
        """A colour or brightness means manual; a bare turn-on restores the last mode."""
        if rgb is None and brightness is None:
            await self.async_set_mode(self.last_on_mode)
            return
        if rgb is not None:
            self.manual_rgb = tuple(int(v) for v in rgb)  # type: ignore[assignment]
        if brightness is not None:
            self.manual_brightness = max(1, min(255, int(brightness)))
        await self.async_set_mode(MODE_MANUAL)

    async def async_turn_off(self) -> None:
        """An explicit off wins over threat mode until you turn the ring on again."""
        await self.async_set_mode(MODE_OFF)

    async def _changed(self) -> None:
        await self._save()
        await self.async_push()

    # --- syncing ------------------------------------------------------------------------

    async def async_push(self) -> None:
        """Send the target now (on a change), then refresh the entities."""
        try:
            async with self._lock:
                state = await self._send_if_needed(force=True)
        except LedError as err:
            self._failed(err)
            self.async_update_listeners()
            return
        self._ok()
        self.async_set_updated_data(state)

    async def _send_if_needed(self, *, force: bool = False) -> LedState:
        target = self.target()
        state = None if force else await self.client.get()
        if state is None or (state.rgb, state.blink) != target:
            state = await self.client.set(*target)
            if (
                self.last_sent is not None
                and not force
                and self.last_sent == target
                and target != ((0, 0, 0), False)
            ):
                _LOGGER.info("%s: LED ring lost its colour (sensor reboot?); sent it again", self.host)
            self.last_sent = target
        self._shown = target
        return state

    async def _async_update_data(self) -> LedState:
        """Every 30 s: read the sensor, and re-send if what it holds differs."""
        try:
            async with self._lock:
                state = await self._send_if_needed()
        except LedError as err:
            self._failed(err)
            raise UpdateFailed(str(err)) from err
        self._ok()
        return state

    def _failed(self, err: LedError) -> None:
        if isinstance(err, LedAuthError | LedNoTokenError) and not self._issue:
            self._issue = True
            ir.async_create_issue(
                self.hass,
                DOMAIN,
                f"led_auth_{self.subentry_id}",
                is_fixable=False,
                severity=ir.IssueSeverity.ERROR,
                translation_key=(
                    "led_token_rejected" if isinstance(err, LedAuthError) else "led_no_token"
                ),
                translation_placeholders={"name": self.title, "host": self.host},
            )

    def _ok(self) -> None:
        if self._issue:
            self._issue = False
            ir.async_delete_issue(self.hass, DOMAIN, f"led_auth_{self.subentry_id}")

    # --- incidents ----------------------------------------------------------------------

    @callback
    def _incidents_changed(self, *_args: Any) -> None:
        if self.mode != MODE_THREAT or self.target() == self._shown:
            return
        self.hass.async_create_task(self.async_push(), eager_start=True)

    # --- lifecycle ----------------------------------------------------------------------

    async def async_start(self) -> None:
        stored = await self._store.async_load() or {}
        if stored.get("mode") in MODES:
            self.mode = stored["mode"]
        if stored.get("last_on_mode") in (MODE_MANUAL, MODE_THREAT):
            self.last_on_mode = stored["last_on_mode"]
        rgb = stored.get("manual_rgb")
        if isinstance(rgb, list) and len(rgb) == 3:
            self.manual_rgb = tuple(int(v) for v in rgb)  # type: ignore[assignment]
        if isinstance(stored.get("manual_brightness"), int):
            self.manual_brightness = stored["manual_brightness"]
        self._unsubs.append(self.hub.async_add_incident_listener(self._incidents_changed))
        self._unsubs.append(self.hub.async_add_listener(self._incidents_changed))
        # Never blocks the Kismet entry: an unreachable ring is just unavailable.
        await self.async_refresh()

    async def _save(self) -> None:
        await self._store.async_save(
            {
                "mode": self.mode,
                "last_on_mode": self.last_on_mode,
                "manual_rgb": list(self.manual_rgb),
                "manual_brightness": self.manual_brightness,
            }
        )

    @callback
    def async_stop(self) -> None:
        for unsub in self._unsubs:
            unsub()
        self._unsubs.clear()

    def diagnostics(self) -> dict[str, Any]:
        state = self.data
        return {
            "title": self.title,
            "host": self.host,
            "mode": self.mode,
            "last_on_mode": self.last_on_mode,
            "level": self.level,
            "target": self.target(),
            "settings": {
                "scope": self.settings.scope,
                "brightness_pct": self.settings.brightness_pct,
                "colours": self.settings.colours,
            },
            "sensor": (
                {"rgb": state.rgb, "blink": state.blink, "capture": state.capture}
                if state
                else None
            ),
            "last_update_success": self.last_update_success,
        }


async def async_validate_led(
    hass: HomeAssistant,
    host: str,
    port: int,
    token: str,
    *,
    client_factory: Callable[..., LedClient] = LedClient,
) -> LedState:
    """One GET, for the subentry flow. Raises an LedError subclass."""
    client = client_factory(async_get_clientsession(hass), host, port, token)
    return await client.get()
