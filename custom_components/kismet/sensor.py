"""Sensors for Kismet."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import (
    PERCENTAGE,
    EntityCategory,
    UnitOfInformation,
    UnitOfTime,
)
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.helpers.restore_state import RestoreEntity
from homeassistant.util import dt as dt_util

from . import KismetConfigEntry
from .entity import (
    KismetDetectorEntity,
    KismetServerEntity,
    KismetSourceEntity,
    new_source_uuids,
)
from .jamdetector import BANDS, KINDS, STATES

PARALLEL_UPDATES = 0

MAX_STATE_LEN = 255
# Keeps the attributes well under the recorder's 16 KiB limit.
MAX_LISTED_INCIDENTS = 10


async def async_setup_entry(
    hass: HomeAssistant,
    entry: KismetConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Set up sensors."""
    async_add_entities(
        [
            KismetDevicesSensor(entry),
            KismetAlertRateSensor(entry),
            KismetOpenIncidentsSensor(entry),
            *([KismetLastCaptureSensor(entry)] if entry.runtime_data.control else []),
            KismetStartedSensor(entry),
            KismetMemorySensor(entry),
        ]
    )

    for subentry_id, detector in entry.runtime_data.detectors.items():
        detector_sensors: list[SensorEntity] = [KismetDetectorUptimeSensor(entry, detector)]
        for band in BANDS:
            detector_sensors += [
                KismetDetectorStateSensor(entry, detector, band),
                KismetDetectorKindSensor(entry, detector, band),
                *(
                    KismetDetectorBandSensor(entry, detector, band, desc)
                    for desc in DETECTOR_BAND_SENSORS
                ),
            ]
        async_add_entities(detector_sensors, config_subentry_id=subentry_id)

    known: set[str] = set()

    @callback
    def _add_sources() -> None:
        new = new_source_uuids(entry, known)
        if not new:
            return
        entities: list[SensorEntity] = []
        for uuid in new:
            entities += [
                KismetPacketsSensor(entry, uuid),
                KismetChannelSensor(entry, uuid),
                KismetLastErrorSensor(entry, uuid),
            ]
        async_add_entities(entities)

    _add_sources()
    entry.async_on_unload(entry.runtime_data.coordinator.async_add_listener(_add_sources))


class KismetDevicesSensor(KismetServerEntity, SensorEntity):
    """Number of devices tracked by Kismet."""

    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = "devices"

    def __init__(self, entry: KismetConfigEntry) -> None:
        super().__init__(entry, "devices")

    @property
    def native_value(self) -> int | None:
        value = self.coordinator.data.status.get("kismet.system.devices.count")
        return int(value) if value is not None else None


class KismetAlertRateSensor(KismetServerEntity, SensorEntity):
    """Alerts received in the last hour."""

    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = "alerts/h"

    def __init__(self, entry: KismetConfigEntry) -> None:
        super().__init__(entry, "alert_rate")
        self._hub = entry.runtime_data.hub

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()

        @callback
        def _on_alert(alert: Any, payload: Any) -> None:
            if alert is not None:
                self.async_write_ha_state()

        self.async_on_remove(self._hub.async_add_listener(_on_alert))

    @property
    def native_value(self) -> int:
        return self._hub.alert_rate()

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        last = self._hub.last_alert
        return {
            "total_since_start": self._hub.total,
            "neighbor_rate": self._hub.neighbor_rate(),
            "last_header": last.header if last else None,
            "last_time": last.time.isoformat() if last else None,
        }


class KismetOpenIncidentsSensor(KismetServerEntity, SensorEntity):
    """Incidents still inside their gap."""

    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = "incidents"

    def __init__(self, entry: KismetConfigEntry) -> None:
        super().__init__(entry, "open_incidents")
        self._hub = entry.runtime_data.hub

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()

        @callback
        def _refresh(*_: Any) -> None:
            self.async_write_ha_state()

        self.async_on_remove(self._hub.async_add_incident_listener(_refresh))
        self.async_on_remove(self._hub.async_add_listener(_refresh))

    @property
    def native_value(self) -> int:
        return len(self._hub.incidents)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        incidents = self._hub.open_incidents()[:MAX_LISTED_INCIDENTS]
        return {
            "incidents": [
                {k: v for k, v in i.as_event_data().items() if k != "last_text"}
                for i in incidents
            ],
            "gap_seconds": int(self._hub.incident_gap),
        }


class KismetLastCaptureSensor(KismetServerEntity, SensorEntity, RestoreEntity):
    """When the last packet capture was taken, with its files (kept over restarts)."""

    _attr_device_class = SensorDeviceClass.TIMESTAMP
    _attr_icon = "mdi:record-rec"

    def __init__(self, entry: KismetConfigEntry) -> None:
        super().__init__(entry, "last_capture")
        assert entry.runtime_data.control is not None
        self._control = entry.runtime_data.control

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        if self._control.last_capture is None and (old := await self.async_get_last_state()):
            when = dt_util.parse_datetime(old.state)
            if when is not None:
                attrs = {
                    k: v
                    for k, v in old.attributes.items()
                    if k in ("label", "pre_path", "post_path", "post_seconds", "reason",
                             "incident_id", "ha_files")
                }
                self._control.last_capture = {**attrs, "time": when.isoformat()}
        self.async_on_remove(self._control.async_add_listener(self.async_write_ha_state))

    @property
    def native_value(self) -> datetime | None:
        last = self._control.last_capture
        return datetime.fromisoformat(last["time"]) if last else None

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        last = self._control.last_capture
        if not last:
            return None
        return {k: v for k, v in last.items() if k != "time"}


class KismetStartedSensor(KismetServerEntity, SensorEntity):
    """When the Kismet server started (HA's preferred form of uptime)."""

    _attr_device_class = SensorDeviceClass.TIMESTAMP

    def __init__(self, entry: KismetConfigEntry) -> None:
        super().__init__(entry, "started")

    @property
    def native_value(self) -> datetime | None:
        start = self.coordinator.data.status.get("kismet.system.timestamp.start_sec")
        if not start:
            return None
        return datetime.fromtimestamp(int(start), tz=UTC)


class KismetMemorySensor(KismetServerEntity, SensorEntity):
    """Kismet resident memory."""

    _attr_device_class = SensorDeviceClass.DATA_SIZE
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = UnitOfInformation.KILOBYTES
    _attr_suggested_unit_of_measurement = UnitOfInformation.MEGABYTES
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_entity_registry_enabled_default = False

    def __init__(self, entry: KismetConfigEntry) -> None:
        super().__init__(entry, "memory")

    @property
    def native_value(self) -> int | None:
        value = self.coordinator.data.status.get("kismet.system.memory.rss")
        return int(value) if value is not None else None


class KismetPacketsSensor(KismetSourceEntity, SensorEntity):
    """Packets in the last minute."""

    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = "packets/min"
    # The counter-delta fallback gives fractions; whole packets read better.
    _attr_suggested_display_precision = 0

    def __init__(self, entry: KismetConfigEntry, uuid: str) -> None:
        super().__init__(entry, uuid, "packets")

    @property
    def native_value(self) -> float | None:
        return self.coordinator.data.packets_per_minute.get(self._uuid)

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        src = self.source
        if src is None:
            return None
        return {
            "total_packets": src.num_packets,
            "error_packets": src.raw.get("kismet.datasource.num_error_packets"),
            "dropped_packets": src.raw.get("kismet.datasource.num_dropped_packets"),
        }


class KismetChannelSensor(KismetSourceEntity, SensorEntity):
    """Current channel, or ``hopping``."""

    def __init__(self, entry: KismetConfigEntry, uuid: str) -> None:
        super().__init__(entry, uuid, "channel")

    @property
    def native_value(self) -> str | None:
        src = self.source
        if src is None:
            return None
        if src.hopping:
            return "hopping"
        return src.channel or None

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        src = self.source
        if src is None:
            return None
        return {
            "hopping": src.hopping,
            "hop_rate": src.hop_rate,
            "hop_channel_count": len(src.hop_channels),
            "channel": src.channel or None,
        }


class KismetLastErrorSensor(KismetSourceEntity, SensorEntity):
    """Last error reported by the datasource."""

    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, entry: KismetConfigEntry, uuid: str) -> None:
        super().__init__(entry, uuid, "last_error")

    @property
    def native_value(self) -> str | None:
        src = self.source
        if src is None:
            return None
        if src.error_reason:
            return src.error_reason[:MAX_STATE_LEN]
        return "none"

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        src = self.source
        if src is None:
            return None
        return {
            "in_error": src.error,
            "warning": src.warning or None,
            "retry_attempts": src.raw.get("kismet.datasource.retry_attempts"),
            "total_retry_attempts": src.raw.get("kismet.datasource.total_retry_attempts"),
        }


# --- ESP32-C5 jamming detector ----------------------------------------------------------


class KismetDetectorStateSensor(KismetDetectorEntity, SensorEntity):
    """learning, normal, suspect, alarm; ``off`` when the band isn't scanned."""

    _attr_device_class = SensorDeviceClass.ENUM
    _attr_options = STATES

    def __init__(self, entry: KismetConfigEntry, detector, band: str) -> None:
        super().__init__(entry, detector, "detector_state", band)

    @property
    def native_value(self) -> str | None:
        state = self.coordinator.data
        return state.band_state(self.band) if state else None


class KismetDetectorKindSensor(KismetDetectorEntity, SensorEntity):
    """Which detector raised SUSPECT or ALARM; ``none`` otherwise."""

    _attr_device_class = SensorDeviceClass.ENUM
    _attr_options = KINDS

    def __init__(self, entry: KismetConfigEntry, detector, band: str) -> None:
        super().__init__(entry, detector, "detector_kind", band)

    @property
    def native_value(self) -> str | None:
        state = self.coordinator.data
        if state is None or state.band_state(self.band) is None:
            return None
        kind = self.band_data.get("kind")
        return kind if kind in KINDS else None


DETECTOR_BAND_SENSORS = (
    SensorEntityDescription(
        key="detector_floor",
        native_unit_of_measurement="dB",
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=1,
    ),
    SensorEntityDescription(
        key="detector_occupancy",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    SensorEntityDescription(
        key="detector_alarms",
        state_class=SensorStateClass.TOTAL_INCREASING,
    ),
    SensorEntityDescription(
        key="detector_clipping",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
    SensorEntityDescription(
        key="detector_learning",
        native_unit_of_measurement=PERCENTAGE,
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
)
# The API field behind each.
_BAND_FIELDS = {
    "detector_floor": "floor_db",
    "detector_occupancy": "occupancy_pct",
    "detector_alarms": "alarms",
    "detector_clipping": "clipped_pct",
    "detector_learning": "learn_pct",
}


class KismetDetectorBandSensor(KismetDetectorEntity, SensorEntity):
    """A number the board reports per band."""

    def __init__(
        self, entry: KismetConfigEntry, detector, band: str, desc: SensorEntityDescription
    ) -> None:
        super().__init__(entry, detector, desc.key, band)
        self.entity_description = desc

    @property
    def native_value(self) -> float | None:
        state = self.coordinator.data
        if state is None or state.band_state(self.band) in (None, "off"):
            return None
        key = self.entity_description.key
        # The floor rise is against a baseline that isn't learned yet.
        if key == "detector_floor" and state.band_state(self.band) == "learning":
            return None
        value = self.band_data.get(_BAND_FIELDS[key])
        return value if isinstance(value, int | float) and not isinstance(value, bool) else None


class KismetDetectorUptimeSensor(KismetDetectorEntity, SensorEntity):
    """Seconds since the board booted."""

    _attr_device_class = SensorDeviceClass.DURATION
    _attr_native_unit_of_measurement = UnitOfTime.SECONDS
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_entity_registry_enabled_default = False

    def __init__(self, entry: KismetConfigEntry, detector) -> None:
        super().__init__(entry, detector, "detector_uptime")

    @property
    def native_value(self) -> float | None:
        state = self.coordinator.data
        return state.uptime_s if state and state.connected else None
