"""Selects: a FlexHD LED ring's mode, and the bands a jamming detector scans."""

from __future__ import annotations

from homeassistant.components.select import SelectEntity
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from . import KismetConfigEntry
from .entity import KismetDetectorEntity, KismetLedEntity
from .jamdetector import SCAN_OPTIONS
from .led import MODES

PARALLEL_UPDATES = 0


async def async_setup_entry(
    hass: HomeAssistant,
    entry: KismetConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """One mode select per LED ring subentry."""
    for subentry_id, ring in entry.runtime_data.leds.items():
        async_add_entities(
            [KismetLedModeSelect(entry, ring)], config_subentry_id=subentry_id
        )
    for subentry_id, detector in entry.runtime_data.detectors.items():
        async_add_entities(
            [KismetDetectorScanSelect(entry, detector)], config_subentry_id=subentry_id
        )


class KismetLedModeSelect(KismetLedEntity, SelectEntity):
    """``off`` always wins; ``threat`` follows the worst open incident."""

    _attr_options = MODES

    def __init__(self, entry: KismetConfigEntry, ring) -> None:
        super().__init__(entry, ring, "led_mode")

    @property
    def current_option(self) -> str:
        return self.ring.mode

    @property
    def available(self) -> bool:
        # The mode is HA's own setting, so it can change while the sensor is unreachable.
        return True

    async def async_select_option(self, option: str) -> None:
        await self.ring.async_set_mode(option)


class KismetDetectorScanSelect(KismetDetectorEntity, SelectEntity):
    """Bands the board sweeps. A band it doesn't scan never alarms."""

    _attr_options = list(SCAN_OPTIONS)

    def __init__(self, entry: KismetConfigEntry, detector) -> None:
        super().__init__(entry, detector, "detector_scan")

    @property
    def current_option(self) -> str | None:
        state = self.coordinator.data
        value = state.settings.get("scan") if state else None
        return next((k for k, v in SCAN_OPTIONS.items() if v == value), None)

    async def async_select_option(self, option: str) -> None:
        await self.detector.async_set("scan", SCAN_OPTIONS[option])
