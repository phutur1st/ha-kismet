"""Long-lived eventbus websocket for Kismet ALERT events."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
import contextlib
from dataclasses import replace
import json
import logging
import random
import time
from typing import Any

import aiohttp
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import CALLBACK_TYPE, HomeAssistant, callback
from homeassistant.util import dt as dt_util

from .alerts import AlertHub
from .api import KismetAuthError, KismetClient, KismetError
from .const import (
    ALERT_RATE_WINDOW,
    BACKFILL_WINDOW,
    RECONNECT_MAX,
    RECONNECT_MIN,
    RECONNECT_STABLE,
    WS_HEARTBEAT,
)
from .location import locate, source_zones
from .models import KismetAlert, device_channel

_LOGGER = logging.getLogger(__name__)

# Small overlap so an alert raised right at disconnect time is not lost; dedup drops repeats.
BACKFILL_OVERLAP = 5.0
# Device lookups are cached per MAC so an alert flood costs one request.
DEVICE_CACHE_TTL = 60.0
DEVICE_LOOKUP_TIMEOUT = 5.0
DEVICE_CACHE_MAX = 256


class KismetEventStream:
    """Subscribes to ALERT on /eventbus/events.ws and reconnects with backoff."""

    def __init__(
        self,
        hass: HomeAssistant,
        entry: ConfigEntry,
        client: KismetClient,
        hub: AlertHub,
        *,
        zones: dict[str, str] | None = None,
        location_margin: float = 6.0,
    ) -> None:
        self.hass = hass
        self.entry = entry
        self.client = client
        self.hub = hub
        self.zones = zones or {}
        self.location_margin = float(location_margin)
        self.connected = False
        self.connect_count = 0
        self.last_error: str | None = None
        self.auth_failed = False
        self._task: asyncio.Task | None = None
        self._ws: aiohttp.ClientWebSocketResponse | None = None
        self._disconnected_at: float | None = None
        self._seeded = False
        self._device_cache: dict[str, tuple[float, list[dict[str, Any]]]] = {}
        self._listeners: list[Callable[[], None]] = []
        self._sleep = asyncio.sleep  # patched in tests

    @callback
    def async_add_listener(self, listener: Callable[[], None]) -> CALLBACK_TYPE:
        """Listen for connection state changes."""
        self._listeners.append(listener)

        @callback
        def _remove() -> None:
            self._listeners.remove(listener)

        return _remove

    def _set_connected(self, value: bool) -> None:
        if self.connected == value:
            return
        self.connected = value
        for listener in list(self._listeners):
            listener()

    @callback
    def async_start(self) -> None:
        """Start the background task."""
        self._task = self.entry.async_create_background_task(
            self.hass, self._run(), f"kismet eventbus {self.entry.entry_id}"
        )

    async def async_stop(self) -> None:
        """Stop the task and close the socket."""
        task, self._task = self._task, None
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        if self._ws is not None and not self._ws.closed:
            await self._ws.close()
        self._ws = None
        self.connected = False
        self._listeners.clear()

    async def _run(self) -> None:
        backoff = RECONNECT_MIN
        while True:
            connected_at: float | None = None
            try:
                if not self._seeded:
                    # Before subscribing, so a live alert is never hidden as a duplicate.
                    await self._seed()
                self._ws = await self.client.ws_connect(WS_HEARTBEAT)
                connected_at = time.monotonic()
                self.connect_count += 1
                self.last_error = None
                await self._ws.send_json({"SUBSCRIBE": "ALERT"})
                self._set_connected(True)
                _LOGGER.debug("Kismet eventbus connected (%s)", self.connect_count)
                if self._disconnected_at is not None:
                    await self._backfill(self._disconnected_at)
                await self._read(self._ws)
                self.last_error = "closed by server"
            except KismetAuthError as err:
                self.last_error = f"auth: {err}"
                self.auth_failed = True
                self._set_connected(False)
                _LOGGER.warning("Kismet eventbus rejected the API key; starting reauth")
                self.entry.async_start_reauth(self.hass)
                return
            except (KismetError, aiohttp.ClientError, TimeoutError) as err:
                self.last_error = str(err) or type(err).__name__
                _LOGGER.debug("Kismet eventbus error: %s", self.last_error)
            finally:
                if self._ws is not None and not self._ws.closed:
                    await self._ws.close()
                self._ws = None
                if self.connected:
                    self._disconnected_at = dt_util.utcnow().timestamp()
                self._set_connected(False)

            if connected_at is not None and time.monotonic() - connected_at >= RECONNECT_STABLE:
                backoff = RECONNECT_MIN
            delay = backoff * random.uniform(0.8, 1.2)
            _LOGGER.debug("Kismet eventbus reconnecting in %.1fs", delay)
            await self._sleep(delay)
            backoff = min(backoff * 2, RECONNECT_MAX)

    async def _read(self, ws: aiohttp.ClientWebSocketResponse) -> None:
        async for msg in ws:
            if msg.type == aiohttp.WSMsgType.TEXT:
                alert = self.parse_message(msg.data)
                if alert is not None:
                    self.hub.async_process(await self._enrich(alert))
            elif msg.type == aiohttp.WSMsgType.ERROR:
                raise aiohttp.ClientError(f"websocket error: {ws.exception()}")
            elif msg.type in (
                aiohttp.WSMsgType.CLOSE,
                aiohttp.WSMsgType.CLOSING,
                aiohttp.WSMsgType.CLOSED,
            ):
                break

    @staticmethod
    def parse_message(raw: str) -> KismetAlert | None:
        """Parse one eventbus frame: ``{"ALERT": {kismet.alert.*}}``."""
        try:
            data: Any = json.loads(raw)
        except ValueError:
            _LOGGER.debug("Ignoring non-JSON eventbus frame")
            return None
        if not isinstance(data, dict):
            return None
        alert = data.get("ALERT")
        if not isinstance(alert, dict):
            return None
        return KismetAlert.from_json(alert)

    def _source_zones(self) -> dict[str, tuple[str, str | None]]:
        if not self.zones:
            return {}
        coordinator = self.entry.runtime_data.coordinator
        data = coordinator.data
        if data is None:
            return {}
        return source_zones(data.sources, data.host_of, data.hosts, self.zones)

    async def _devices(self, mac: str) -> list[dict[str, Any]] | None:
        """The transmitter's device records, cached per MAC. None if the lookup failed."""
        now = dt_util.utcnow().timestamp()
        cached = self._device_cache.get(mac)
        if cached is not None and now - cached[0] < DEVICE_CACHE_TTL:
            return cached[1]
        try:
            async with asyncio.timeout(DEVICE_LOOKUP_TIMEOUT):
                devices = await self.client.get_devices_by_mac(mac)
        except (KismetError, TimeoutError) as err:
            _LOGGER.debug("Kismet device lookup for %s failed: %s", mac, err)
            return None
        if len(self._device_cache) > DEVICE_CACHE_MAX:
            self._device_cache.clear()
        self._device_cache[mac] = (now, devices)
        return devices

    async def _enrich(self, alert: KismetAlert) -> KismetAlert:
        """Add what the transmitter's device record knows. Best effort.

        - Channel: Kismet takes an alert's channel from the beacon's DS Parameter Set
          tag, which 5 GHz beacons usually omit, so those alerts arrive with channel 0.
        - Location: which sensor zone hears the transmitter best (when zones are set).

        Neighbor alerts are skipped; they are noise and would cost a request each.
        """
        alert = self.hub.classify(alert)
        mac = alert.device_mac
        if alert.neighbor or mac is None:
            return alert
        zones = self._source_zones()
        if alert.channel is not None and not zones:
            return alert
        devices = await self._devices(mac)
        if devices is None:
            return alert
        if alert.channel is None:
            found = device_channel(devices)
            if found is not None:
                alert = alert.with_device_channel(*found)
        if zones:
            at = alert.timestamp or dt_util.utcnow().timestamp()
            alert = replace(
                alert, location=locate(devices, zones, at, self.location_margin)
            )
        return alert

    async def _backfill(self, disconnected_at: float) -> None:
        now = dt_util.utcnow().timestamp()
        since = max(disconnected_at - BACKFILL_OVERLAP, now - BACKFILL_WINDOW)
        try:
            alerts = await self.client.get_alerts_since(since)
        except KismetError as err:
            _LOGGER.debug("Kismet alert backfill failed: %s", err)
            return
        parsed = sorted(
            (KismetAlert.from_json(a) for a in alerts if isinstance(a, dict)),
            key=lambda a: a.timestamp,
        )
        replayed = 0
        for a in parsed:
            if a.timestamp >= since and self.hub.async_process(
                await self._enrich(a), backfilled=True
            ):
                replayed += 1
        if replayed:
            _LOGGER.info("Replayed %s Kismet alerts missed while disconnected", replayed)

    async def _seed(self) -> None:
        """Load the last hour of alerts into the hub once, without firing events."""
        since = dt_util.utcnow().timestamp() - ALERT_RATE_WINDOW
        try:
            alerts = await self.client.get_alerts_since(since)
        except KismetError as err:
            _LOGGER.debug("Kismet alert history load failed: %s", err)
            return
        self._seeded = True
        seeded = self.hub.async_seed(
            [
                a
                for a in (KismetAlert.from_json(r) for r in alerts if isinstance(r, dict))
                if a.timestamp >= since
            ]
        )
        _LOGGER.debug("Loaded %s Kismet alerts from the last hour", seeded)
