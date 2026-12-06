"""Event entities: every Kismet alert, incidents, and jamming detector state changes."""

from __future__ import annotations

from typing import Any

from homeassistant.components.event import EventEntity
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from . import KismetConfigEntry
from .const import EVENT_TYPE_OTHER, EXTRA_ALERT_HEADERS, INCIDENT_PHASES
from .entity import KismetDetectorEntity, server_device_info
from .jamdetector import BANDS, EVENT_TYPES
from .models import KismetAlert

PARALLEL_UPDATES = 0

# Seen in every build; used when /alerts/definitions.json could not be read.
FALLBACK_HEADERS = (
    "APSPOOF",
    "BCASTDISCON",
    "CHANCHANGE",
    "DEAUTHFLOOD",
    "SOURCEERROR",
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: KismetConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Set up the alert event entity."""
    async_add_entities([KismetAlertEvent(entry), KismetIncidentEvent(entry)])
    for subentry_id, detector in entry.runtime_data.detectors.items():
        async_add_entities(
            [KismetDetectorEvent(entry, detector, band) for band in BANDS],
            config_subentry_id=subentry_id,
        )


class KismetAlertEvent(EventEntity):
    """Fires on each Kismet alert; event_type is the lowercased alert header.

    Neighbor alerts fire ``kismet_neighbor_alert`` instead and skip this entity, so the
    logbook shows what matters. The state is written in the bus event's context, so the
    activity's "What happened" shows the described alert (see logbook.py).
    """

    _attr_has_entity_name = True
    _attr_translation_key = "alert"
    _attr_should_poll = False

    def __init__(self, entry: KismetConfigEntry) -> None:
        self._hub = entry.runtime_data.hub
        headers = entry.runtime_data.alert_headers or list(FALLBACK_HEADERS)
        self._types = {h.lower() for h in (*headers, *EXTRA_ALERT_HEADERS)}
        self._attr_event_types = sorted(self._types) + [EVENT_TYPE_OTHER]
        self._attr_unique_id = f"{entry.entry_id}:server:alert"
        self._attr_device_info = server_device_info(entry)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self.async_on_remove(self._hub.async_add_listener(self._on_alert))

    @callback
    def _on_alert(self, alert: KismetAlert | None, payload: dict[str, Any] | None) -> None:
        if alert is None or payload is None or alert.neighbor:
            return
        event_type = alert.header.lower()
        if event_type not in self._types:
            event_type = EVENT_TYPE_OTHER
        self._trigger_event(event_type, payload)
        if self._hub.context is not None:
            self.async_set_context(self._hub.context)
        self.async_write_ha_state()



class KismetIncidentEvent(EventEntity):
    """Fires when an incident opens, escalates or closes."""

    _attr_has_entity_name = True
    _attr_translation_key = "incident"
    _attr_should_poll = False
    _attr_event_types = list(INCIDENT_PHASES)

    def __init__(self, entry: KismetConfigEntry) -> None:
        self._hub = entry.runtime_data.hub
        self._attr_unique_id = f"{entry.entry_id}:server:incident"
        self._attr_device_info = server_device_info(entry)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self.async_on_remove(self._hub.async_add_incident_listener(self._on_incident))

    @callback
    def _on_incident(self, phase: str, payload: dict[str, Any]) -> None:
        self._trigger_event(phase, {k: v for k, v in payload.items() if k != "phase"})
        if self._hub.context is not None:
            self.async_set_context(self._hub.context)
        self.async_write_ha_state()


class KismetDetectorEvent(KismetDetectorEntity, EventEntity):
    """Fires when a band changes state (event_type: the new state).

    The board's state changes since the last poll (every 10 s), each in order.
    """

    _attr_event_types = EVENT_TYPES

    def __init__(self, entry: KismetConfigEntry, detector, band: str) -> None:
        super().__init__(entry, detector, "detector_event", band)

    @callback
    def _handle_coordinator_update(self) -> None:
        for ev in self.detector.new_events:
            if ev.get("band") != self.band or ev.get("to") not in EVENT_TYPES:
                continue
            self._trigger_event(
                ev["to"],
                {
                    "from": ev.get("from"),
                    "kind": ev.get("kind"),
                    "floor_db": ev.get("floor_db"),
                    "at": ev.get("at"),
                },
            )
            self.async_write_ha_state()  # one state per change, so none is lost
        super()._handle_coordinator_update()
