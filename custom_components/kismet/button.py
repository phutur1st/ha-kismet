"""Buttons: admin actions (only with an admin key), and a jamming detector's relearn."""

from __future__ import annotations

from homeassistant.components.button import ButtonEntity
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from . import KismetConfigEntry
from .control import ControlError, KismetControl
from .entity import (
    KismetDetectorEntity,
    KismetSourceEntity,
    new_source_uuids,
    server_device_info,
)

PARALLEL_UPDATES = 1


async def async_setup_entry(
    hass: HomeAssistant,
    entry: KismetConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Set up buttons."""
    for subentry_id, detector in entry.runtime_data.detectors.items():
        async_add_entities(
            [KismetDetectorRelearnButton(entry, detector)], config_subentry_id=subentry_id
        )
    control = entry.runtime_data.control
    if control is None:
        return
    async_add_entities([KismetLockAndCaptureButton(entry, control)])

    known: set[str] = set()

    @callback
    def _add_sources() -> None:
        new = new_source_uuids(entry, known)
        if new:
            async_add_entities(KismetResumeHopButton(entry, control, u) for u in new)

    _add_sources()
    entry.async_on_unload(entry.runtime_data.coordinator.async_add_listener(_add_sources))


class KismetLockAndCaptureButton(ButtonEntity):
    """Follow the newest open incident (lock + capture), or just capture."""

    _attr_has_entity_name = True
    _attr_translation_key = "lock_and_capture"
    _attr_icon = "mdi:record-rec"

    def __init__(self, entry: KismetConfigEntry, control: KismetControl) -> None:
        self._control = control
        self._attr_unique_id = f"{entry.entry_id}:server:lock_and_capture"
        self._attr_device_info = server_device_info(entry)

    async def async_press(self) -> None:
        try:
            await self._control.lock_and_capture()
        except ControlError as err:
            raise HomeAssistantError(str(err)) from err


class KismetResumeHopButton(KismetSourceEntity, ButtonEntity):
    """Put a datasource back to hopping."""

    _attr_icon = "mdi:debug-step-over"

    def __init__(
        self, entry: KismetConfigEntry, control: KismetControl, uuid: str
    ) -> None:
        super().__init__(entry, uuid, "resume_hop")
        self._control = control

    async def async_press(self) -> None:
        try:
            await self._control.resume_hop(self._uuid)
        except ControlError as err:
            raise HomeAssistantError(str(err)) from err


class KismetDetectorRelearnButton(KismetDetectorEntity, ButtonEntity):
    """The board forgets both bands' baselines and learns them again.

    Use it after moving the board or changing the APs around it. Until it has learned
    (about a minute) it can't raise SUSPECT or ALARM.
    """

    _attr_icon = "mdi:school-outline"

    def __init__(self, entry: KismetConfigEntry, detector) -> None:
        super().__init__(entry, detector, "detector_relearn")

    async def async_press(self) -> None:
        await self.detector.async_command({"c": "relearn"})
