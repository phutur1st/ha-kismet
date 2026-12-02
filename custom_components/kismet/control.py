"""Channel locks, packet captures and MAC watches with the admin key (0.3.0).

Every lock expires, and hopping is restored on unload and, for locks a previous run left
behind, at startup. Locks are recorded in HA storage only so they can be undone.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
import logging
from pathlib import Path
import re
import shutil
import time
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import CALLBACK_TYPE, Context, HomeAssistant, callback
from homeassistant.helpers.event import async_call_later
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .alerts import AlertHub
from .api import (
    KismetAdminClient,
    KismetClient,
    KismetCommandError,
    KismetError,
    valid_label,
)
from .captures import captures_root, pick_captures_root, remove_capture
from .const import (
    DEFAULT_CAPTURE_SECONDS,
    DOMAIN,
    EVENT_KISMET_CAPTURE,
    FOLLOW_MIN_SEVERITY,
    FOLLOW_OWN_MIN_SEVERITY,
    INCIDENT_CLOSED,
    INCIDENT_ESCALATED,
    INCIDENT_OPENED,
    MAX_CAPTURE_SECONDS,
    MAX_LOCK_DURATION,
)
from .coordinator import KismetCoordinator

_LOGGER = logging.getLogger(__name__)

STORAGE_VERSION = 1
_CHANNEL_NUMBER = re.compile(r"^(\d+)")
_LABEL_JUNK = re.compile(r"[^A-Za-z0-9_-]+")

# Copies of a capture's transmitter traffic in HA's media folder (readonly streams).
MAX_STREAMS = 4
MAX_STREAM_BYTES = 100 * 1024 * 1024
MEDIA_RETENTION = 14 * 24 * 3600

BAND_24 = "2.4"
BAND_5 = "5"


class ControlError(Exception):
    """A control request could not be carried out; the message is for the user."""


def channel_band(channel: str) -> str | None:
    """``"6"`` -> 2.4, ``"40"``/``"40HT40+"`` -> 5. None if it isn't a channel number."""
    match = _CHANNEL_NUMBER.match(channel or "")
    if match is None:
        return None
    number = int(match.group(1))
    if 1 <= number <= 14:
        return BAND_24
    if 32 <= number <= 177:
        return BAND_5
    return None


def make_label(prefix: str) -> str:
    """A snapshot label Kismet accepts: ``manual-20261202-135500``."""
    stamp = dt_util.utcnow().strftime("%Y%m%d-%H%M%S")
    label = _LABEL_JUNK.sub("-", f"{prefix}-{stamp}").strip("-")[:64]
    return label or stamp


@dataclass(slots=True)
class ChannelLock:
    """One datasource held on a fixed channel."""

    uuid: str
    name: str
    channel: str
    until: float
    reason: str
    cancel: CALLBACK_TYPE | None = None

    def as_dict(self) -> dict[str, Any]:
        """Attributes for the lock sensor."""
        return {
            "channel": self.channel,
            "until": datetime.fromtimestamp(self.until, tz=UTC).isoformat(),
            "reason": self.reason,
        }


class KismetControl:
    """Admin-key actions for one config entry."""

    def __init__(
        self,
        hass: HomeAssistant,
        entry: ConfigEntry,
        admin: KismetAdminClient,
        hub: AlertHub,
        coordinator: KismetCoordinator,
        *,
        follow: bool,
        followers: dict[str, str],
        reader: KismetClient | None = None,
        captures_dir: Path | None = None,
    ) -> None:
        self.hass = hass
        self.entry = entry
        self.admin = admin
        # Readonly client and folder for copying captured traffic into HA.
        self.reader = reader
        self.captures_dir = captures_dir
        self.hub = hub
        self.coordinator = coordinator
        self.follow = follow
        self.followers = followers
        self.locks: dict[str, ChannelLock] = {}
        self.last_capture: dict[str, Any] | None = None
        self._store: Store[dict[str, Any]] = Store(
            hass, STORAGE_VERSION, f"{DOMAIN}.{entry.entry_id}.locks"
        )
        self._capture_lock = asyncio.Lock()
        self._followed: set[str] = set()
        self._listeners: list[Callable[[], None]] = []
        self._unsub_incidents: CALLBACK_TYPE | None = None

    # -- listeners -------------------------------------------------------------------

    @callback
    def async_add_listener(self, listener: Callable[[], None]) -> CALLBACK_TYPE:
        """Listen for lock and capture changes."""
        self._listeners.append(listener)

        @callback
        def _remove() -> None:
            self._listeners.remove(listener)

        return _remove

    def _notify(self) -> None:
        for listener in list(self._listeners):
            listener()

    # -- lifecycle -------------------------------------------------------------------

    async def async_start(self) -> None:
        """Undo locks a previous run left behind, then follow incidents if enabled."""
        stored = await self._store.async_load() or {}
        for uuid in stored.get("locked", []):
            try:
                await self.admin.set_hop(uuid)
                _LOGGER.info("Resumed hopping on %s, locked by an earlier run", uuid)
            except (KismetError, ValueError) as err:
                _LOGGER.warning("Could not resume hopping on %s: %s", uuid, err)
        await self._save()
        if self.follow:
            self._unsub_incidents = self.hub.async_add_incident_listener(self._on_incident)

    async def async_stop(self) -> None:
        """Release every lock (called on unload)."""
        if self._unsub_incidents is not None:
            self._unsub_incidents()
            self._unsub_incidents = None
        for lock in list(self.locks.values()):
            await self._release(lock, save=False)
        await self._save()
        self._listeners.clear()

    async def _save(self) -> None:
        await self._store.async_save({"locked": sorted(self.locks)})

    # -- lookups ---------------------------------------------------------------------

    def resolve(self, source: str) -> tuple[str, str]:
        """(uuid, name) for a datasource name or uuid."""
        data = self.coordinator.data
        if data is not None:
            src = data.source_by_name(source) or data.sources.get(source)
            if src is not None:
                return src.uuid, src.name
        raise ControlError(f"No Kismet datasource named {source!r}")

    def follower_for(self, channel: str) -> str | None:
        """The follower datasource name for a channel's band."""
        band = channel_band(channel)
        return self.followers.get(band) if band else None

    # -- locks -----------------------------------------------------------------------

    async def lock_channel(
        self, source: str, channel: str, duration: float, reason: str = "manual"
    ) -> ChannelLock:
        """Hold a datasource on ``channel`` for ``duration`` seconds."""
        uuid, name = self.resolve(source)
        channel = str(channel).strip()
        if channel_band(channel) is None:
            raise ControlError(f"{channel!r} is not a Wi-Fi channel")
        duration = max(1.0, min(float(duration), MAX_LOCK_DURATION))
        try:
            await self.admin.set_channel(uuid, channel)
        except (KismetError, ValueError) as err:
            raise ControlError(f"Kismet refused to lock {name} on {channel}: {err}") from err

        old = self.locks.get(uuid)
        if old is not None and old.cancel is not None:
            old.cancel()
        lock = ChannelLock(
            uuid=uuid,
            name=name,
            channel=channel,
            until=dt_util.utcnow().timestamp() + duration,
            reason=reason,
        )

        @callback
        def _expire(_now: Any) -> None:
            lock.cancel = None
            self.entry.async_create_task(
                self.hass, self._release(lock), f"kismet resume hop {name}"
            )

        lock.cancel = async_call_later(self.hass, duration, _expire)
        self.locks[uuid] = lock
        await self._save()
        _LOGGER.info("Locked %s on channel %s for %ss (%s)", name, channel, int(duration), reason)
        self._notify()
        return lock

    async def resume_hop(self, source: str) -> None:
        """End a lock early, or put any datasource back to hopping."""
        uuid, name = self.resolve(source)
        lock = self.locks.get(uuid)
        if lock is not None:
            await self._release(lock)
            return
        try:
            await self.admin.set_hop(uuid)
        except (KismetError, ValueError) as err:
            raise ControlError(f"Kismet refused to resume hopping on {name}: {err}") from err

    async def _release(self, lock: ChannelLock, *, save: bool = True) -> None:
        if lock.cancel is not None:
            lock.cancel()
            lock.cancel = None
        try:
            await self.admin.set_hop(lock.uuid)
            _LOGGER.info("Resumed hopping on %s", lock.name)
        except (KismetError, ValueError) as err:
            # Keep it recorded so the next start retries.
            _LOGGER.warning("Could not resume hopping on %s: %s", lock.name, err)
            return
        if self.locks.get(lock.uuid) is lock:
            del self.locks[lock.uuid]
        if save:
            await self._save()
        self._notify()

    # -- captures --------------------------------------------------------------------

    async def capture(
        self,
        label: str | None = None,
        post_seconds: int = DEFAULT_CAPTURE_SECONDS,
        *,
        reason: str = "manual",
        incident_id: str | None = None,
        macs: list[str] | None = None,
    ) -> dict[str, Any]:
        """Save Kismet's packet ring plus the next ``post_seconds`` on the server.

        With ``macs``, the same window of those transmitters' live traffic is also
        copied into HA's media folder (``media/kismet/<label>/<mac>.pcapng``).
        """
        label = label or make_label(incident_id or reason)
        if not valid_label(label):
            raise ControlError(
                "Capture labels may only use letters, digits, '-', '_' and '.', up to 64"
            )
        post_seconds = max(1, min(int(post_seconds), MAX_CAPTURE_SECONDS))
        if self._capture_lock.locked():
            raise ControlError("A capture is already running")
        async with self._capture_lock:
            copies = self.hass.async_create_task(
                self._copy_streams(label, list(macs or [])[:MAX_STREAMS], post_seconds),
                f"kismet copy {label}",
            )
            try:
                result = await self.admin.snapshot(label, post_seconds)
            except KismetError as err:
                copies.cancel()
                raise ControlError(f"Kismet could not take the capture: {err}") from err
            try:
                ha_files = await copies
            except Exception:  # noqa: BLE001 - copies must never fail the capture
                _LOGGER.exception("Copying capture %s into HA failed", label)
                ha_files = []
        info = {
            "label": result.get("label", label),
            "pre_path": result.get("pre_path"),
            "post_path": result.get("post_path"),
            "post_seconds": post_seconds,
            "reason": reason,
            "incident_id": incident_id,
            "ha_files": ha_files,
            "time": dt_util.utcnow().isoformat(),
        }
        self.last_capture = info
        if incident_id:
            self.hub.set_capture_label(incident_id, info["label"])
        self.hass.bus.async_fire(
            EVENT_KISMET_CAPTURE, {"entry_id": self.entry.entry_id, "action": "saved", **info}
        )
        self._notify()
        return info

    async def lock_and_capture(
        self,
        incident_id: str | None = None,
        *,
        reason: str = "button",
        post_seconds: int = DEFAULT_CAPTURE_SECONDS,
    ) -> dict[str, Any]:
        """Follow an incident (lock its follower radio) and capture.

        Without ``incident_id`` the newest open incident is used. If the incident is no
        longer open, or there is none, it only captures.
        """
        incidents = self.hub.open_incidents()
        if incident_id is None:
            incident = incidents[0] if incidents else None
        else:
            incident = next((i for i in incidents if i.id == incident_id), None)
        if incident is None:
            return await self.capture(
                post_seconds=post_seconds, reason=reason, incident_id=incident_id
            )
        # Released when the incident closes, like an automatic follow.
        self._followed.add(incident.id)
        await self._follow(incident.id, incident.channels, lock_seconds=MAX_LOCK_DURATION)
        return await self.capture(
            post_seconds=post_seconds,
            reason=reason,
            incident_id=incident.id,
            macs=list(incident.transmitters),
        )

    # -- copies into HA --------------------------------------------------------------

    async def _copy_streams(self, label: str, macs: list[str], seconds: int) -> list[str]:
        """Record each transmitter's live pcap stream for ``seconds``. Best effort."""
        # The folder is made even without copies, so every capture shows on the
        # dashboard card (and can be deleted there).
        try:
            if self.captures_dir is None:
                self.captures_dir = await self.hass.async_add_executor_job(
                    pick_captures_root, self.hass
                )
            folder = self.captures_dir / label
            await self.hass.async_add_executor_job(self._prepare_media, folder)
        except OSError as err:
            # Copies are extra; the capture on the Kismet server must still succeed.
            _LOGGER.warning("No folder for capture copies, skipping them: %s", err)
            return []
        if not macs or self.reader is None:
            return []
        results = await asyncio.gather(
            *(self._copy_one(folder, mac, seconds) for mac in macs),
            return_exceptions=True,
        )
        files: list[str] = []
        for mac, result in zip(macs, results, strict=True):
            if isinstance(result, BaseException):
                _LOGGER.warning("Could not copy %s traffic for %s: %s", mac, label, result)
            elif result:
                files.append(result)
        return files

    async def _copy_one(self, folder: Path, mac: str, seconds: int) -> str | None:
        assert self.reader is not None
        devices = await self.reader.get_devices_by_mac(mac)
        key = next(
            (
                str(d["kismet.device.base.key"])
                for d in devices
                if d.get("kismet.device.base.key")
                and str(d.get("kismet.device.base.phyname", "IEEE802.11")) == "IEEE802.11"
            ),
            None,
        )
        if key is None:
            return None
        path = folder / f"{mac.replace(':', '').lower()}.pcapng"
        handle = await self.hass.async_add_executor_job(path.open, "wb")
        try:

            async def sink(chunk: bytes) -> None:
                await self.hass.async_add_executor_job(handle.write, chunk)

            written = await self.reader.stream_device_pcap(
                key, seconds, sink, max_bytes=MAX_STREAM_BYTES
            )
        finally:
            await self.hass.async_add_executor_job(handle.close)
        if not written:
            await self.hass.async_add_executor_job(path.unlink, True)
            return None
        return str(path)

    @staticmethod
    def _prepare_media(folder: Path) -> None:
        """Create the capture folder and drop copies older than the retention."""
        root = folder.parent
        root.mkdir(parents=True, exist_ok=True)
        cutoff = time.time() - MEDIA_RETENTION
        for old in root.iterdir():
            if old.is_dir() and old.stat().st_mtime < cutoff:
                shutil.rmtree(old, ignore_errors=True)
        folder.mkdir(exist_ok=True)

    async def delete_capture(self, label: str, *, context: Context | None = None) -> dict[str, Any]:
        """Delete a capture: Kismet's snapshot on the server, then HA's copy.

        HA's copy is deleted even when Kismet's can't be; ``kismet`` in the result says
        what happened there: deleted, missing (already pruned), unsupported (Kismet
        without the delete route) or error.
        """
        if not valid_label(label):
            raise ControlError("That isn't a capture label")
        kismet = "deleted"
        detail: str | None = None
        try:
            if not await self.admin.delete_snapshot(label):
                kismet = "missing"
        except KismetCommandError as err:
            if err.status == 404:
                kismet = "unsupported"
            else:
                kismet, detail = "error", str(err)
        except KismetError as err:
            kismet, detail = "error", str(err)
        root = self.captures_dir or captures_root(self.hass)
        ha_deleted = await self.hass.async_add_executor_job(remove_capture, root, label)
        result: dict[str, Any] = {"label": label, "kismet": kismet, "ha_deleted": ha_deleted}
        if detail:
            result["detail"] = detail
        if self.last_capture and self.last_capture.get("label") == label:
            self.last_capture = {**self.last_capture, "deleted": True, "ha_files": []}
            self._notify()
        self.hass.bus.async_fire(
            EVENT_KISMET_CAPTURE,
            {"entry_id": self.entry.entry_id, "action": "deleted", **result},
            context=context,
        )
        return result

    # -- MAC watch -------------------------------------------------------------------

    async def watch_mac(self, mac: str, kind: str, *, add: bool) -> None:
        """Add or remove a MAC on Kismet's DEVICEFOUND/DEVICELOST list."""
        try:
            await self.admin.mac_alert(mac.upper(), kind, add=add)
        except (KismetError, ValueError) as err:
            raise ControlError(f"Kismet refused the watch list change: {err}") from err

    # -- follow incidents ------------------------------------------------------------

    @callback
    def _on_incident(self, phase: str, payload: dict[str, Any]) -> None:
        incident_id = payload.get("incident_id")
        if not incident_id:
            return
        if phase == INCIDENT_CLOSED:
            if incident_id in self._followed:
                self._followed.discard(incident_id)
                for lock in list(self.locks.values()):
                    if lock.reason == incident_id:
                        self.entry.async_create_task(
                            self.hass, self._release(lock), f"kismet release {lock.name}"
                        )
            return
        if incident_id in self._followed or payload.get("backfilled"):
            return
        level = int(payload.get("severity_level") or 0)
        # Same rule as the push automation: high or above, or medium and above when it
        # involves your own network (from the first alert or after an escalation).
        wanted = phase in (INCIDENT_OPENED, INCIDENT_ESCALATED) and (
            level >= FOLLOW_MIN_SEVERITY
            or (bool(payload.get("own_network")) and level >= FOLLOW_OWN_MIN_SEVERITY)
        )
        if not wanted:
            return
        self._followed.add(incident_id)
        self.entry.async_create_task(
            self.hass,
            self._auto_follow(
                incident_id,
                list(payload.get("channels") or []),
                list(payload.get("transmitters") or [payload.get("transmitter")]),
            ),
            f"kismet follow {incident_id}",
        )

    async def _auto_follow(
        self, incident_id: str, channels: list[str], macs: list[str]
    ) -> None:
        # Held until the incident closes; the maximum is only a safety net.
        await self._follow(incident_id, channels, lock_seconds=MAX_LOCK_DURATION)
        try:
            await self.capture(
                reason="incident",
                incident_id=incident_id,
                macs=[m for m in macs if m and ":" in m],
            )
        except ControlError as err:
            _LOGGER.warning("Capture for incident %s failed: %s", incident_id, err)

    async def _follow(
        self, incident_id: str, channels: list[str], *, lock_seconds: float
    ) -> None:
        for channel in reversed(channels):
            follower = self.follower_for(channel)
            if follower is None:
                continue
            try:
                await self.lock_channel(follower, channel, lock_seconds, reason=incident_id)
            except ControlError as err:
                _LOGGER.warning("Could not follow incident %s: %s", incident_id, err)
            return
        _LOGGER.debug("Incident %s has no channel a follower covers", incident_id)
