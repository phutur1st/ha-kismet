"""A jamming detector's alarm beep (boards with a buzzer; not the headless build)."""

from __future__ import annotations

from typing import Any

from homeassistant.components.switch import SwitchEntity
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from . import KismetConfigEntry
from .entity import KismetDetectorEntity
from .jamdetector import JamDetector

PARALLEL_UPDATES = 1


async def async_setup_entry(
    hass: HomeAssistant,
    entry: KismetConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Added once the board has said what it is: a headless one has no buzzer."""
    for subentry_id, detector in entry.runtime_data.detectors.items():
        added: list[bool] = []

        @callback
        def _add(
            detector: JamDetector = detector, added: list[bool] = added, sub: str = subentry_id
        ) -> None:
            state = detector.data
            if added or state is None or not state.device or state.headless:
                return
            if "beep" not in state.settings:
                return
            added.append(True)
            async_add_entities([KismetDetectorBeepSwitch(entry, detector)], config_subentry_id=sub)

        _add()
        entry.async_on_unload(detector.async_add_listener(_add))


class KismetDetectorBeepSwitch(KismetDetectorEntity, SwitchEntity):
    """Beep on ALARM."""

    _attr_entity_category = EntityCategory.CONFIG

    def __init__(self, entry: KismetConfigEntry, detector: JamDetector) -> None:
        super().__init__(entry, detector, "detector_beep")

    @property
    def is_on(self) -> bool | None:
        state = self.coordinator.data
        value = state.settings.get("beep") if state else None
        return value if isinstance(value, bool) else None

    async def async_turn_on(self, **kwargs: Any) -> None:
        await self.detector.async_set("beep", True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self.detector.async_set("beep", False)
