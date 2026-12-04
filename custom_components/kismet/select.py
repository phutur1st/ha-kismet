"""FlexHD LED ring mode: off, manual or threat."""

from __future__ import annotations

from homeassistant.components.select import SelectEntity
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from . import KismetConfigEntry
from .entity import KismetLedEntity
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
