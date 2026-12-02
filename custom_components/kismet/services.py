"""Actions that need the admin key: channel lock, capture, MAC watch."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import (
    HomeAssistant,
    ServiceCall,
    ServiceResponse,
    SupportsResponse,
    callback,
)
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import config_validation as cv
import voluptuous as vol

from .api import MAC_ALERT_KINDS
from .const import (
    DEFAULT_CAPTURE_SECONDS,
    DEFAULT_LOCK_DURATION,
    DOMAIN,
    MAX_CAPTURE_SECONDS,
    MAX_LOCK_DURATION,
    MIN_LOCK_DURATION,
)
from .control import ControlError
from .models import normalize_mac

if TYPE_CHECKING:
    from .control import KismetControl

ATTR_ENTRY = "config_entry_id"
ATTR_DATASOURCE = "datasource"
ATTR_CHANNEL = "channel"
ATTR_DURATION = "duration"
ATTR_LABEL = "label"
ATTR_POST_SECONDS = "post_seconds"
ATTR_MAC = "mac"
ATTR_TYPE = "type"
ATTR_INCIDENT = "incident_id"

SERVICE_LOCK_CHANNEL = "lock_channel"
SERVICE_RESUME_HOP = "resume_hop"
SERVICE_CAPTURE = "capture"
SERVICE_WATCH_MAC = "watch_mac"
SERVICE_UNWATCH_MAC = "unwatch_mac"

_DURATION = vol.All(
    vol.Coerce(int), vol.Range(min=MIN_LOCK_DURATION, max=MAX_LOCK_DURATION)
)


def _mac(value: Any) -> str:
    try:
        return normalize_mac(str(value))
    except ValueError as err:
        raise vol.Invalid(f"not a MAC address: {value}") from err


BASE = {vol.Optional(ATTR_ENTRY): cv.string}
LOCK_SCHEMA = vol.Schema(
    {
        **BASE,
        vol.Required(ATTR_DATASOURCE): cv.string,
        vol.Required(ATTR_CHANNEL): vol.All(cv.string, vol.Length(min=1, max=16)),
        vol.Optional(ATTR_DURATION, default=DEFAULT_LOCK_DURATION): _DURATION,
    }
)
RESUME_SCHEMA = vol.Schema({**BASE, vol.Required(ATTR_DATASOURCE): cv.string})
CAPTURE_SCHEMA = vol.Schema(
    {
        **BASE,
        vol.Optional(ATTR_LABEL): vol.All(cv.string, vol.Length(min=1, max=64)),
        vol.Optional(ATTR_POST_SECONDS, default=DEFAULT_CAPTURE_SECONDS): vol.All(
            vol.Coerce(int), vol.Range(min=1, max=MAX_CAPTURE_SECONDS)
        ),
        # Optional: follow this incident (lock its follower radio) and label the
        # capture with it. Can't be combined with datasource/channel.
        vol.Exclusive(ATTR_INCIDENT, "target"): vol.All(cv.string, vol.Length(min=1, max=40)),
        # Optional: also copy these transmitters' traffic into HA's media folder.
        vol.Optional(ATTR_MAC): vol.All(cv.ensure_list, vol.Length(max=4), [_mac]),
        # Optional: lock this datasource on this channel first.
        vol.Inclusive(ATTR_DATASOURCE, "lock"): cv.string,
        vol.Inclusive(ATTR_CHANNEL, "lock"): vol.All(cv.string, vol.Length(min=1, max=16)),
        vol.Optional(ATTR_DURATION, default=DEFAULT_LOCK_DURATION): _DURATION,
    }
)
WATCH_SCHEMA = vol.Schema(
    {
        **BASE,
        vol.Required(ATTR_MAC): _mac,
        vol.Optional(ATTR_TYPE, default="both"): vol.In(MAC_ALERT_KINDS),
    }
)


def _control(hass: HomeAssistant, call: ServiceCall) -> KismetControl:
    entries = [
        e
        for e in hass.config_entries.async_entries(DOMAIN)
        if e.state is ConfigEntryState.LOADED
        and (ATTR_ENTRY not in call.data or e.entry_id == call.data[ATTR_ENTRY])
    ]
    controls = [e.runtime_data.control for e in entries if e.runtime_data.control]
    if not controls:
        raise ServiceValidationError(
            "No Kismet server with an admin key is set up. Add one in the integration's "
            "options to use channel control and captures."
        )
    if len(controls) > 1:
        raise ServiceValidationError(f"Several Kismet servers; set {ATTR_ENTRY}.")
    return controls[0]


async def _run(coro: Any) -> Any:
    try:
        return await coro
    except ControlError as err:
        raise HomeAssistantError(str(err)) from err


@callback
def async_setup_services(hass: HomeAssistant) -> None:
    """Register the admin actions (they fail cleanly without an admin key)."""

    async def lock_channel(call: ServiceCall) -> None:
        control = _control(hass, call)
        await _run(
            control.lock_channel(
                call.data[ATTR_DATASOURCE], call.data[ATTR_CHANNEL], call.data[ATTR_DURATION]
            )
        )

    async def resume_hop(call: ServiceCall) -> None:
        await _run(_control(hass, call).resume_hop(call.data[ATTR_DATASOURCE]))

    async def capture(call: ServiceCall) -> ServiceResponse:
        control = _control(hass, call)
        if ATTR_INCIDENT in call.data:
            if ATTR_DATASOURCE in call.data or ATTR_LABEL in call.data:
                raise ServiceValidationError(
                    f"{ATTR_INCIDENT} can't be combined with {ATTR_DATASOURCE} or {ATTR_LABEL}"
                )
            return await _run(
                control.lock_and_capture(
                    call.data[ATTR_INCIDENT],
                    reason="manual",
                    post_seconds=call.data[ATTR_POST_SECONDS],
                )
            )
        if ATTR_DATASOURCE in call.data:
            await _run(
                control.lock_channel(
                    call.data[ATTR_DATASOURCE],
                    call.data[ATTR_CHANNEL],
                    call.data[ATTR_DURATION],
                )
            )
        return await _run(
            control.capture(
                call.data.get(ATTR_LABEL),
                call.data[ATTR_POST_SECONDS],
                macs=call.data.get(ATTR_MAC),
            )
        )

    async def watch(call: ServiceCall, *, add: bool) -> None:
        await _run(
            _control(hass, call).watch_mac(call.data[ATTR_MAC], call.data[ATTR_TYPE], add=add)
        )

    async def watch_mac(call: ServiceCall) -> None:
        await watch(call, add=True)

    async def unwatch_mac(call: ServiceCall) -> None:
        await watch(call, add=False)

    hass.services.async_register(DOMAIN, SERVICE_LOCK_CHANNEL, lock_channel, LOCK_SCHEMA)
    hass.services.async_register(DOMAIN, SERVICE_RESUME_HOP, resume_hop, RESUME_SCHEMA)
    hass.services.async_register(
        DOMAIN,
        SERVICE_CAPTURE,
        capture,
        CAPTURE_SCHEMA,
        supports_response=SupportsResponse.OPTIONAL,
    )
    hass.services.async_register(DOMAIN, SERVICE_WATCH_MAC, watch_mac, WATCH_SCHEMA)
    hass.services.async_register(DOMAIN, SERVICE_UNWATCH_MAC, unwatch_mac, WATCH_SCHEMA)
