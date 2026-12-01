"""The Kismet WIDS integration."""

from __future__ import annotations

from dataclasses import dataclass
import logging

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import (
    CONF_API_KEY,
    CONF_SCAN_INTERVAL,
    CONF_URL,
    CONF_VERIFY_SSL,
    Platform,
)
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .alerts import AlertHub
from .api import KismetClient, KismetError
from .const import (
    CONF_ACTIVE_WINDOW,
    CONF_MIN_SEVERITY,
    DEFAULT_ACTIVE_WINDOW,
    DEFAULT_MIN_SEVERITY,
    DEFAULT_SCAN_INTERVAL,
)
from .coordinator import KismetCoordinator, clear_source_issues
from .entity import server_device_info
from .eventstream import KismetEventStream

_LOGGER = logging.getLogger(__name__)

PLATFORMS: list[Platform] = [Platform.BINARY_SENSOR, Platform.EVENT, Platform.SENSOR]


@dataclass(slots=True)
class KismetRuntimeData:
    """Objects shared by the platforms of one entry."""

    client: KismetClient
    coordinator: KismetCoordinator
    hub: AlertHub
    stream: KismetEventStream
    alert_headers: list[str]
    server_device_id: str | None = None


type KismetConfigEntry = ConfigEntry[KismetRuntimeData]


async def async_setup_entry(hass: HomeAssistant, entry: KismetConfigEntry) -> bool:
    """Set up Kismet from a config entry."""
    client = KismetClient(
        async_get_clientsession(hass, verify_ssl=entry.data.get(CONF_VERIFY_SSL, True)),
        entry.data[CONF_URL],
        entry.data[CONF_API_KEY],
        verify_ssl=entry.data.get(CONF_VERIFY_SSL, True),
    )
    options = entry.options
    coordinator = KismetCoordinator(
        hass,
        entry,
        client,
        scan_interval=int(options.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)),
    )
    clear_source_issues(hass, entry.entry_id)
    await coordinator.async_config_entry_first_refresh()

    try:
        definitions = await client.get_alert_definitions()
    except KismetError as err:
        _LOGGER.debug("Could not read alert definitions: %s", err)
        definitions = []
    headers = sorted(
        {
            str(d["kismet.alert.definition.header"])
            for d in definitions
            if isinstance(d, dict) and d.get("kismet.alert.definition.header")
        }
    )

    hub = AlertHub(
        hass,
        entry.entry_id,
        window=float(options.get(CONF_ACTIVE_WINDOW, DEFAULT_ACTIVE_WINDOW)),
        min_severity=str(options.get(CONF_MIN_SEVERITY, DEFAULT_MIN_SEVERITY)),
    )
    stream = KismetEventStream(hass, entry, client, hub)
    entry.runtime_data = KismetRuntimeData(
        client=client,
        coordinator=coordinator,
        hub=hub,
        stream=stream,
        alert_headers=headers,
    )
    # Register the server first so host devices can point at it with via_device_id.
    server = dr.async_get(hass).async_get_or_create(
        config_entry_id=entry.entry_id, **server_device_info(entry)
    )
    entry.runtime_data.server_device_id = server.id

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    stream.async_start()
    entry.async_on_unload(entry.add_update_listener(_async_update_listener))
    return True


async def _async_update_listener(hass: HomeAssistant, entry: KismetConfigEntry) -> None:
    """Reload on options change."""
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: KismetConfigEntry) -> bool:
    """Unload a config entry."""
    unloaded = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unloaded:
        await entry.runtime_data.stream.async_stop()
        entry.runtime_data.hub.async_shutdown()
    return unloaded
