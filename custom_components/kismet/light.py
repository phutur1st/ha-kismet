"""FlexHD LED ring as a light: on/off, colour and brightness.

Turning it off sets the ring's mode to ``off``, which threat mode never overrides. A
colour or brightness sets ``manual``; a bare turn-on goes back to the mode it was in.
"""

from __future__ import annotations

from typing import Any

from homeassistant.components.light import (
    ATTR_BRIGHTNESS,
    ATTR_RGB_COLOR,
    ColorMode,
    LightEntity,
)
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from . import KismetConfigEntry
from .entity import KismetLedEntity
from .led import MODE_OFF, MODE_THREAT

PARALLEL_UPDATES = 0


async def async_setup_entry(
    hass: HomeAssistant,
    entry: KismetConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """One light per LED ring subentry."""
    for subentry_id, ring in entry.runtime_data.leds.items():
        async_add_entities([KismetLedLight(entry, ring)], config_subentry_id=subentry_id)


class KismetLedLight(KismetLedEntity, LightEntity):
    """The ring's colour. In threat mode it mirrors the threat colour."""

    _attr_name = None
    _attr_color_mode = ColorMode.RGB
    _attr_supported_color_modes = {ColorMode.RGB}

    def __init__(self, entry: KismetConfigEntry, ring) -> None:
        super().__init__(entry, ring, None)

    @property
    def is_on(self) -> bool:
        return self.ring.mode != MODE_OFF

    @property
    def rgb_color(self) -> tuple[int, int, int] | None:
        if self.ring.mode == MODE_THREAT:
            return self.ring.threat_colour()[0]
        return self.ring.manual_rgb

    @property
    def brightness(self) -> int | None:
        if self.ring.mode == MODE_THREAT:
            return self.ring.threat_brightness
        return self.ring.manual_brightness

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        rgb, blink = self.ring.target()
        return {
            "mode": self.ring.mode,
            "threat_level": self.ring.level,
            "sent_rgb": list(rgb),
            "blink": blink,
        }

    async def async_turn_on(self, **kwargs: Any) -> None:
        await self.ring.async_turn_on(
            rgb=kwargs.get(ATTR_RGB_COLOR), brightness=kwargs.get(ATTR_BRIGHTNESS)
        )

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self.ring.async_turn_off()


