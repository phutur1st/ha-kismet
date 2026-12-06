"""Base entities and device helpers."""

from __future__ import annotations

from typing import TYPE_CHECKING

from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import KismetCoordinator
from .models import Datasource

if TYPE_CHECKING:
    from . import KismetConfigEntry
    from .jamdetector import JamDetector
    from .led import LedRing


def server_device_info(entry: KismetConfigEntry) -> DeviceInfo:
    """Device for the Kismet server itself."""
    coordinator = entry.runtime_data.coordinator
    status = coordinator.data.status if coordinator.data else {}
    name = status.get("kismet.system.server_name") or "Kismet"
    return DeviceInfo(
        identifiers={(DOMAIN, f"{entry.entry_id}:server")},
        name=str(name),
        manufacturer="Kismet Wireless",
        model="Kismet server",
        sw_version=status.get("kismet.system.version") or None,
        configuration_url=coordinator.client.url,
    )


def host_device_info(entry: KismetConfigEntry, host_key: str | None) -> DeviceInfo:
    """Device for a remote capture host, or the server for local sources."""
    if host_key is None:
        return server_device_info(entry)
    coordinator = entry.runtime_data.coordinator
    host = coordinator.data.hosts.get(host_key) if coordinator.data else None
    label = host.label if host else host_key
    info = DeviceInfo(
        identifiers={(DOMAIN, f"{entry.entry_id}:host:{host_key}")},
        name=label,
        manufacturer="Kismet Wireless",
        model=(host.hardware if host and host.hardware else "Remote capture"),
    )
    if entry.runtime_data.server_device_id:
        info["via_device_id"] = entry.runtime_data.server_device_id
    return info


class KismetServerEntity(CoordinatorEntity[KismetCoordinator]):
    """Entity attached to the server device."""

    _attr_has_entity_name = True

    def __init__(self, entry: KismetConfigEntry, key: str) -> None:
        super().__init__(entry.runtime_data.coordinator)
        self._entry = entry
        self._attr_unique_id = f"{entry.entry_id}:server:{key}"
        self._attr_translation_key = key
        self._attr_device_info = server_device_info(entry)


class KismetSourceEntity(CoordinatorEntity[KismetCoordinator]):
    """Entity bound to one datasource uuid."""

    _attr_has_entity_name = True

    def __init__(self, entry: KismetConfigEntry, uuid: str, key: str) -> None:
        super().__init__(entry.runtime_data.coordinator)
        self._entry = entry
        self._uuid = uuid
        data = self.coordinator.data
        src = data.sources[uuid]
        self._source_name = src.name
        self._attr_unique_id = f"{entry.entry_id}:{uuid}:{key}"
        self._attr_translation_key = key
        self._attr_translation_placeholders = {"source": src.name}
        self._attr_device_info = host_device_info(entry, data.host_of.get(uuid))

    @property
    def source(self) -> Datasource | None:
        """Current datasource, if still reported."""
        if self.coordinator.data is None:
            return None
        return self.coordinator.data.sources.get(self._uuid)

    @property
    def available(self) -> bool:
        """Unavailable when the server is unreachable or the source vanished."""
        return super().available and self.source is not None


def new_source_uuids(entry: KismetConfigEntry, known: set[str]) -> list[str]:
    """Return uuids not yet in ``known`` and add them."""
    data = entry.runtime_data.coordinator.data
    if data is None:
        return []
    new = [u for u in data.sources if u not in known]
    known.update(new)
    return new


class KismetLedEntity(CoordinatorEntity["LedRing"]):
    """Entity of one FlexHD LED ring (a config subentry)."""

    _attr_has_entity_name = True

    def __init__(self, entry: KismetConfigEntry, ring: LedRing, key: str | None) -> None:
        super().__init__(ring)
        self._entry = entry
        self.ring = ring
        self._attr_unique_id = f"{entry.entry_id}:led:{ring.subentry_id}:{key or 'light'}"
        if key:
            self._attr_translation_key = key
        info = DeviceInfo(
            identifiers={(DOMAIN, f"{entry.entry_id}:led:{ring.subentry_id}")},
            name=ring.title,
            manufacturer="Ubiquiti",
            model="FlexHD LED ring",
            configuration_url=None,
        )
        if entry.runtime_data.server_device_id:
            info["via_device_id"] = entry.runtime_data.server_device_id
        self._attr_device_info = info



class KismetDetectorEntity(CoordinatorEntity["JamDetector"]):
    """Entity of one ESP32-C5 jamming detector (a config subentry)."""

    _attr_has_entity_name = True

    def __init__(
        self,
        entry: KismetConfigEntry,
        detector: JamDetector,
        key: str,
        band: str | None = None,
    ) -> None:
        from .jamdetector import BAND_KEYS, BANDS

        super().__init__(detector)
        self._entry = entry
        self.detector = detector
        self.band = band
        suffix = f"{key}_{BAND_KEYS[band]}" if band else key
        self._attr_unique_id = f"{entry.entry_id}:jam:{detector.subentry_id}:{suffix}"
        self._attr_translation_key = key
        if band:
            self._attr_translation_placeholders = {"band": BANDS[band]}
        state = detector.data
        info = DeviceInfo(
            identifiers={detector.device_identifier},
            name=detector.title,
            manufacturer="ESP-WiFi-Jam-Detector",
            model=(state.model if state else None) or "ESP32-C5 jamming detector",
            sw_version=(state.device.get("fw") if state else None),
            serial_number=(state.device.get("id") if state else None),
        )
        if entry.runtime_data.server_device_id:
            info["via_device_id"] = entry.runtime_data.server_device_id
        self._attr_device_info = info

    @property
    def band_data(self) -> dict:
        state = self.coordinator.data
        return state.band(self.band) if state and self.band else {}
