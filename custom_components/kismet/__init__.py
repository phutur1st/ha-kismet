"""The Kismet WIDS integration."""

from __future__ import annotations

from dataclasses import dataclass, field
import logging
from pathlib import Path

from homeassistant.components.frontend import add_extra_js_url
from homeassistant.components.http import StaticPathConfig
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import (
    CONF_API_KEY,
    CONF_SCAN_INTERVAL,
    CONF_URL,
    CONF_VERIFY_SSL,
    Platform,
)
from homeassistant.core import HomeAssistant
from homeassistant.helpers import config_validation as cv, device_registry as dr
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.typing import ConfigType

from .alerts import AlertHub
from .api import KismetAdminClient, KismetClient, KismetError
from .captures import (
    CARD_FILE,
    STATIC_URL,
    KismetCaptureView,
    async_register_websocket,
    pick_captures_root,
)
from .const import (
    CONF_ACTIVE_WINDOW,
    CONF_ADMIN_KEY,
    CONF_FOLLOW_INCIDENTS,
    CONF_FOLLOWER_5,
    CONF_FOLLOWER_24,
    CONF_INCIDENT_GAP,
    CONF_LOCATION_MARGIN,
    CONF_MIN_SEVERITY,
    CONF_OWN_BSSIDS,
    CONF_OWN_ONLY_ALERTS,
    CONF_SENSOR_ZONES,
    DEFAULT_ACTIVE_WINDOW,
    DEFAULT_FOLLOWER_5,
    DEFAULT_FOLLOWER_24,
    DEFAULT_INCIDENT_GAP,
    DEFAULT_LOCATION_MARGIN,
    DEFAULT_MIN_SEVERITY,
    DEFAULT_OWN_ONLY_ALERTS,
    DEFAULT_SCAN_INTERVAL,
    DOMAIN,
)
from .control import BAND_5, BAND_24, KismetControl
from .coordinator import KismetCoordinator, clear_source_issues
from .entity import server_device_info
from .eventstream import KismetEventStream
from .jamdetector import SUBENTRY_DETECTOR, JamDetector
from .led import SUBENTRY_LED, LedRing
from .location import parse_zones
from .services import async_setup_services

_LOGGER = logging.getLogger(__name__)

PLATFORMS: list[Platform] = [
    Platform.BINARY_SENSOR,
    Platform.BUTTON,
    Platform.EVENT,
    Platform.LIGHT,
    Platform.NUMBER,
    Platform.SELECT,
    Platform.SENSOR,
    Platform.SWITCH,
]

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)
# Bumped with the card so browsers fetch the new file.
CARD_VERSION = "0.6.0"


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Register the integration's actions and the capture download view."""
    async_setup_services(hass)
    hass.http.register_view(KismetCaptureView(hass))
    async_register_websocket(hass)
    # Ship the captures card: served from www/ and loaded on every frontend page.
    await hass.http.async_register_static_paths(
        [StaticPathConfig(STATIC_URL, str(Path(__file__).parent / "www"), cache_headers=False)]
    )
    if "frontend" in hass.config.components:
        add_extra_js_url(hass, f"{STATIC_URL}/{CARD_FILE}?v={CARD_VERSION}")
    return True


@dataclass(slots=True)
class KismetRuntimeData:
    """Objects shared by the platforms of one entry."""

    client: KismetClient
    coordinator: KismetCoordinator
    hub: AlertHub
    stream: KismetEventStream
    alert_headers: list[str]
    server_device_id: str | None = None
    # Only with an admin key (channel control, captures, MAC watch).
    control: KismetControl | None = None
    # FlexHD LED rings, by subentry id.
    leds: dict[str, LedRing] = field(default_factory=dict)
    # ESP32-C5 jamming detectors (through rf-jamwatch), by subentry id.
    detectors: dict[str, JamDetector] = field(default_factory=dict)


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
        own_bssids=options.get(CONF_OWN_BSSIDS, []),
        own_only_alerts=options.get(CONF_OWN_ONLY_ALERTS, list(DEFAULT_OWN_ONLY_ALERTS)),
        incident_gap=float(options.get(CONF_INCIDENT_GAP, DEFAULT_INCIDENT_GAP)),
    )
    try:
        zones = parse_zones(options.get(CONF_SENSOR_ZONES, ""))
    except ValueError as err:
        # The options form validates this; only a hand-edited entry gets here.
        _LOGGER.warning("Ignoring unreadable sensor zone line: %s", err)
        zones = {}
    stream = KismetEventStream(
        hass,
        entry,
        client,
        hub,
        zones=zones,
        location_margin=float(options.get(CONF_LOCATION_MARGIN, DEFAULT_LOCATION_MARGIN)),
    )
    entry.runtime_data = KismetRuntimeData(
        client=client,
        coordinator=coordinator,
        hub=hub,
        stream=stream,
        alert_headers=headers,
    )
    if entry.data.get(CONF_ADMIN_KEY):
        try:
            # Decided now so the media browser finds earlier copies after a restart.
            captures_dir = await hass.async_add_executor_job(pick_captures_root, hass)
        except OSError as err:
            _LOGGER.warning("Kismet capture copies are off: %s", err)
            captures_dir = None
        admin = KismetAdminClient(
            async_get_clientsession(hass, verify_ssl=entry.data.get(CONF_VERIFY_SSL, True)),
            entry.data[CONF_URL],
            entry.data[CONF_ADMIN_KEY],
            verify_ssl=entry.data.get(CONF_VERIFY_SSL, True),
        )
        entry.runtime_data.control = KismetControl(
            hass,
            entry,
            admin,
            hub,
            coordinator,
            follow=bool(options.get(CONF_FOLLOW_INCIDENTS, False)),
            followers={
                BAND_24: str(options.get(CONF_FOLLOWER_24, DEFAULT_FOLLOWER_24)),
                BAND_5: str(options.get(CONF_FOLLOWER_5, DEFAULT_FOLLOWER_5)),
            },
            reader=client,
            captures_dir=captures_dir,
        )
        await entry.runtime_data.control.async_start()

    for subentry in entry.subentries.values():
        if subentry.subentry_type == SUBENTRY_LED:
            ring = LedRing(hass, entry.entry_id, subentry, hub)
            await ring.async_start()
            entry.runtime_data.leds[subentry.subentry_id] = ring
        elif subentry.subentry_type == SUBENTRY_DETECTOR:
            detector = JamDetector(hass, entry.entry_id, subentry)
            # Never blocks the Kismet entry: an unreachable detector is just unavailable.
            await detector.async_refresh()
            entry.runtime_data.detectors[subentry.subentry_id] = detector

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
        if entry.runtime_data.control is not None:
            await entry.runtime_data.control.async_stop()
        for ring in entry.runtime_data.leds.values():
            ring.async_stop()
        entry.runtime_data.hub.async_shutdown()
    return unloaded
