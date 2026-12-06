"""A jamming detector's settings: one number per setting the board lists in its hello."""

from __future__ import annotations

from typing import Any

from homeassistant.components.number import NumberEntity, NumberMode
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from . import KismetConfigEntry
from .entity import KismetDetectorEntity
from .jamdetector import HEADLESS_ONLY_SCREEN, JamDetector

PARALLEL_UPDATES = 1


async def async_setup_entry(
    hass: HomeAssistant,
    entry: KismetConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """The board describes its settings, so they are added once it has answered."""
    for subentry_id, detector in entry.runtime_data.detectors.items():
        known: set[str] = set()

        @callback
        def _add(
            detector: JamDetector = detector, known: set[str] = known, sub: str = subentry_id
        ) -> None:
            state = detector.data
            if state is None or not state.device:
                return
            new = [
                p
                for p in state.params
                if p["k"] not in known
                and not (state.headless and p["k"] in HEADLESS_ONLY_SCREEN)
            ]
            if not new:
                return
            known.update(p["k"] for p in new)
            async_add_entities(
                [KismetDetectorSetting(entry, detector, p) for p in new],
                config_subentry_id=sub,
            )

        _add()
        entry.async_on_unload(detector.async_add_listener(_add))


class KismetDetectorSetting(KismetDetectorEntity, NumberEntity):
    """One detector setting; the board checks the range and saves it to flash."""

    _attr_entity_category = EntityCategory.CONFIG
    _attr_mode = NumberMode.BOX

    def __init__(
        self, entry: KismetConfigEntry, detector: JamDetector, param: dict[str, Any]
    ) -> None:
        super().__init__(entry, detector, f"detector_set_{param['k']}")
        # The board's own names; it has no translations.
        self._attr_translation_key = None
        self._attr_name = str(param.get("n") or param["k"])
        self._key = param["k"]
        self._attr_native_min_value = param["min"]
        self._attr_native_max_value = param["max"]
        self._attr_native_step = param.get("step") or 1
        self._attr_native_unit_of_measurement = param.get("u") or None

    @property
    def native_value(self) -> float | None:
        state = self.coordinator.data
        value = state.settings.get(self._key) if state else None
        return value if isinstance(value, int | float) and not isinstance(value, bool) else None

    async def async_set_native_value(self, value: float) -> None:
        await self.detector.async_set(self._key, round(value))
