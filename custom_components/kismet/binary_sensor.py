"""Binary sensors for Kismet."""

from __future__ import annotations

from typing import Any

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from . import KismetConfigEntry
from .const import ACTIVE_ANY, ACTIVE_GROUPS
from .entity import (
    KismetDetectorEntity,
    KismetLedEntity,
    KismetServerEntity,
    KismetSourceEntity,
    new_source_uuids,
    server_device_info,
)
from .jamdetector import BANDS

PARALLEL_UPDATES = 0


async def async_setup_entry(
    hass: HomeAssistant,
    entry: KismetConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Set up binary sensors."""
    entities: list[BinarySensorEntity] = [KismetEventbusSensor(entry)]
    entities += [
        KismetActiveSensor(entry, group) for group in (*ACTIVE_GROUPS, ACTIVE_ANY)
    ]
    async_add_entities(entities)

    known: set[str] = set()

    @callback
    def _add_sources() -> None:
        new = new_source_uuids(entry, known)
        if not new:
            return
        sensors: list[BinarySensorEntity] = [KismetSourceRunningSensor(entry, u) for u in new]
        if entry.runtime_data.control is not None:
            sensors += [KismetChannelLockSensor(entry, u) for u in new]
        async_add_entities(sensors)

    _add_sources()
    entry.async_on_unload(entry.runtime_data.coordinator.async_add_listener(_add_sources))

    for subentry_id, ring in entry.runtime_data.leds.items():
        async_add_entities([KismetLedCaptureSensor(entry, ring)], config_subentry_id=subentry_id)

    for subentry_id, detector in entry.runtime_data.detectors.items():
        async_add_entities(
            [
                KismetDetectorConnectedSensor(entry, detector),
                *(KismetDetectorAlarmSensor(entry, detector, band) for band in BANDS),
            ],
            config_subentry_id=subentry_id,
        )


class KismetSourceRunningSensor(KismetSourceEntity, BinarySensorEntity):
    """Datasource is running, not paused and not in error."""

    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY

    def __init__(self, entry: KismetConfigEntry, uuid: str) -> None:
        super().__init__(entry, uuid, "running")

    @property
    def is_on(self) -> bool | None:
        src = self.source
        return src.is_up if src else None

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        src = self.source
        if src is None:
            return None
        return {
            "running": src.running,
            "paused": src.paused,
            "error": src.error,
            "error_reason": src.error_reason or None,
            "remote_ip": src.remote_ip,
            "interface": src.interface or None,
            "hardware": src.hardware or None,
            "uuid": src.uuid,
        }


class KismetEventbusSensor(KismetServerEntity, BinarySensorEntity):
    """Eventbus websocket connected."""

    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, entry: KismetConfigEntry) -> None:
        super().__init__(entry, "eventbus")
        self._stream = entry.runtime_data.stream

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self.async_on_remove(self._stream.async_add_listener(self.async_write_ha_state))

    @property
    def available(self) -> bool:
        # Independent of the REST poll.
        return True

    @property
    def is_on(self) -> bool:
        return self._stream.connected

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {
            "connect_count": self._stream.connect_count,
            "last_error": self._stream.last_error,
        }


class KismetActiveSensor(BinarySensorEntity):
    """On while a matching alert was seen within the active window."""

    _attr_has_entity_name = True
    _attr_device_class = BinarySensorDeviceClass.PROBLEM
    _attr_should_poll = False

    def __init__(self, entry: KismetConfigEntry, group: str) -> None:
        self._hub = entry.runtime_data.hub
        self._group = group
        self._attr_unique_id = f"{entry.entry_id}:server:active_{group}"
        self._attr_translation_key = f"active_{group}"
        self._attr_device_info = server_device_info(entry)

    async def async_added_to_hass(self) -> None:
        @callback
        def _update(alert: Any, payload: Any) -> None:
            self.async_write_ha_state()

        self.async_on_remove(self._hub.async_add_listener(_update))

    @property
    def is_on(self) -> bool:
        return self._hub.is_active(self._group)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        state = self._hub.groups[self._group]
        last = state.last
        attrs: dict[str, Any] = {
            "count": self._hub.window_count(self._group),
            "window_seconds": int(self._hub.window),
            "last_header": last.header if last else None,
            "last_transmitter": last.transmitter_mac if last else None,
            "last_text": last.text if last else None,
            "last_time": last.time.isoformat() if last else None,
        }
        if self._group in ACTIVE_GROUPS:
            attrs["headers"] = sorted(ACTIVE_GROUPS[self._group])
        return attrs


class KismetChannelLockSensor(KismetSourceEntity, BinarySensorEntity):
    """On while the integration holds this datasource on one channel."""

    _attr_icon = "mdi:lock-outline"

    def __init__(self, entry: KismetConfigEntry, uuid: str) -> None:
        super().__init__(entry, uuid, "channel_locked")
        assert entry.runtime_data.control is not None
        self._control = entry.runtime_data.control

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self.async_on_remove(self._control.async_add_listener(self.async_write_ha_state))

    @property
    def is_on(self) -> bool:
        return self._uuid in self._control.locks

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        lock = self._control.locks.get(self._uuid)
        return lock.as_dict() if lock else None


class KismetLedCaptureSensor(KismetLedEntity, BinarySensorEntity):
    """Problem: the sensor's own capture processes are down (its ring blinks blue).

    Complements the "... running" sensors, which show what Kismet receives.
    """

    _attr_device_class = BinarySensorDeviceClass.PROBLEM
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, entry: KismetConfigEntry, ring) -> None:
        super().__init__(entry, ring, "led_capture")

    @property
    def is_on(self) -> bool | None:
        state = self.coordinator.data
        if state is None or state.capture not in ("ok", "down"):
            return None
        return state.capture == "down"


class KismetDetectorAlarmSensor(KismetDetectorEntity, BinarySensorEntity):
    """The board's own verdict: this band is in ALARM (and being scanned).

    Kismet's RFJAMMING alert (the "Jamming active" sensor) waits until an ALARM has
    held for jamwatch's ESP_ALARM_HOLD_SECONDS; this one follows the board at once.
    """

    _attr_device_class = BinarySensorDeviceClass.PROBLEM

    def __init__(self, entry: KismetConfigEntry, detector, band: str) -> None:
        super().__init__(entry, detector, "detector_alarm", band)

    @property
    def is_on(self) -> bool | None:
        state = self.coordinator.data
        if state is None or not state.connected or not self.band_data:
            return None
        return bool(self.band_data.get("alarm"))

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        rec = self.band_data
        if not rec:
            return None
        return {
            "kind": rec.get("kind"),
            "raised_for_s": rec.get("raised_for_s"),
            "last_alarm_kind": rec.get("last_alarm_kind"),
        }


class KismetDetectorConnectedSensor(KismetDetectorEntity, BinarySensorEntity):
    """jamwatch is talking to the board over USB."""

    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, entry: KismetConfigEntry, detector) -> None:
        super().__init__(entry, detector, "detector_connected")

    @property
    def is_on(self) -> bool | None:
        state = self.coordinator.data
        return state.connected if state else None
