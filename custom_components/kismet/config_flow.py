"""Config flow for Kismet."""

from __future__ import annotations

from collections.abc import Mapping
import logging
from typing import Any

from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    ConfigSubentryFlow,
    OptionsFlow,
    SubentryFlowResult,
)
from homeassistant.const import (
    CONF_API_KEY,
    CONF_NAME,
    CONF_SCAN_INTERVAL,
    CONF_URL,
    CONF_VERIFY_SSL,
)
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import selector
from homeassistant.helpers.aiohttp_client import async_get_clientsession
import voluptuous as vol

from .api import (
    KismetAdminClient,
    KismetAuthError,
    KismetClient,
    KismetConnectionError,
    KismetNotKismetError,
    normalize_url,
)
from .const import (
    CONF_ACTIVE_WINDOW,
    CONF_ADMIN_KEY,
    CONF_EXPECTED_SOURCES,
    CONF_FOLLOW_INCIDENTS,
    CONF_FOLLOWER_5,
    CONF_FOLLOWER_24,
    CONF_INCIDENT_GAP,
    CONF_LOCATION_MARGIN,
    CONF_MIN_SEVERITY,
    CONF_OWN_BSSIDS,
    CONF_OWN_ONLY_ALERTS,
    CONF_REMOVE_ADMIN_KEY,
    CONF_SENSOR_ZONES,
    CONF_SOURCE_GRACE,
    DEFAULT_ACTIVE_WINDOW,
    DEFAULT_FOLLOWER_5,
    DEFAULT_FOLLOWER_24,
    DEFAULT_INCIDENT_GAP,
    DEFAULT_LOCATION_MARGIN,
    DEFAULT_MIN_SEVERITY,
    DEFAULT_OWN_ONLY_ALERTS,
    DEFAULT_SCAN_INTERVAL,
    DEFAULT_SOURCE_GRACE,
    DOMAIN,
    MAX_SCAN_INTERVAL,
    MIN_SCAN_INTERVAL,
    SEVERITY_LEVELS,
)
from .jamdetector import (
    CONF_DETECTOR_HOST,
    CONF_DETECTOR_PORT,
    CONF_DETECTOR_TOKEN,
    DEFAULT_DETECTOR_PORT,
    SUBENTRY_DETECTOR,
    DetectorAuthError,
    DetectorConnectionError,
    DetectorError,
    DetectorNoTokenError,
    async_validate_detector,
)
from .led import (
    CONF_LED_HOST,
    CONF_LED_PORT,
    CONF_LED_TOKEN,
    CONF_THREAT_BRIGHTNESS,
    CONF_THREAT_SCOPE,
    DEFAULT_LED_PORT,
    DEFAULT_THREAT_BRIGHTNESS,
    DEFAULT_THREAT_COLOURS,
    LEVELS,
    SCOPE_PUSH,
    SCOPES,
    SUBENTRY_LED,
    LedAuthError,
    LedConnectionError,
    LedError,
    LedNoTokenError,
    async_validate_led,
    blink_key,
    colour_key,
)
from .location import parse_zones
from .models import normalize_mac

_LOGGER = logging.getLogger(__name__)

PASSWORD = selector.TextSelector(
    selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
)


async def validate_input(
    hass: HomeAssistant, url: str, api_key: str, verify_ssl: bool
) -> dict[str, Any]:
    """Check the key works and is not an admin key. Returns the status dict.

    Raises ValueError (bad URL) or a Kismet* error.
    """
    client = KismetClient(
        async_get_clientsession(hass, verify_ssl=verify_ssl),
        url,
        api_key,
        verify_ssl=verify_ssl,
    )
    status = await client.get_status()
    if await client.is_admin_key():
        raise AdminKeyError
    return status


class AdminKeyError(Exception):
    """The main key must be readonly; admin keys go in the separate option."""


async def validate_admin_key(
    hass: HomeAssistant, url: str, admin_key: str, verify_ssl: bool
) -> str | None:
    """Return an error code, or None if the key has the admin role."""
    client = KismetAdminClient(
        async_get_clientsession(hass, verify_ssl=verify_ssl),
        url,
        admin_key,
        verify_ssl=verify_ssl,
    )
    try:
        if not await client.is_admin_key():
            return "not_admin_key"
    except KismetConnectionError:
        return "cannot_connect"
    except Exception:
        _LOGGER.exception("Unexpected error checking the Kismet admin key")
        return "unknown"
    return None


def _errors_for(err: Exception) -> str:
    if isinstance(err, ValueError):
        return "invalid_url"
    if isinstance(err, KismetAuthError):
        return "invalid_auth"
    if isinstance(err, AdminKeyError):
        return "admin_key"
    if isinstance(err, KismetNotKismetError):
        return "not_kismet"
    if isinstance(err, KismetConnectionError):
        return "cannot_connect"
    return "unknown"


async def _try(
    hass: HomeAssistant, url: str, api_key: str, verify_ssl: bool
) -> tuple[dict[str, Any] | None, str | None]:
    try:
        return await validate_input(hass, url, api_key, verify_ssl), None
    except (
        ValueError,
        KismetAuthError,
        KismetConnectionError,
        KismetNotKismetError,
        AdminKeyError,
    ) as err:
        return None, _errors_for(err)
    except Exception:
        _LOGGER.exception("Unexpected error validating Kismet")
        return None, "unknown"


class KismetConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for Kismet."""

    VERSION = 1

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> KismetOptionsFlow:
        """Options flow."""
        return KismetOptionsFlow()

    @classmethod
    @callback
    def async_get_supported_subentry_types(
        cls, config_entry: ConfigEntry
    ) -> dict[str, type[ConfigSubentryFlow]]:
        """FlexHD LED rings and ESP32-C5 jamming detectors are added under the entry."""
        return {SUBENTRY_LED: LedRingSubentryFlow, SUBENTRY_DETECTOR: JamDetectorSubentryFlow}

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """First step: URL and readonly API key."""
        errors: dict[str, str] = {}
        if user_input is not None:
            verify = user_input.get(CONF_VERIFY_SSL, True)
            status, error = await _try(
                self.hass, user_input[CONF_URL], user_input[CONF_API_KEY], verify
            )
            if error:
                errors["base"] = error
            else:
                url = normalize_url(user_input[CONF_URL])
                await self.async_set_unique_id(url)
                self._abort_if_unique_id_configured()
                assert status is not None
                title = str(status.get("kismet.system.server_name") or "Kismet")
                return self.async_create_entry(
                    title=title,
                    data={
                        CONF_URL: url,
                        CONF_API_KEY: user_input[CONF_API_KEY],
                        CONF_VERIFY_SSL: verify,
                    },
                )

        schema = vol.Schema(
            {
                vol.Required(CONF_URL, default=(user_input or {}).get(CONF_URL, "http://")): str,
                vol.Required(CONF_API_KEY): PASSWORD,
                vol.Optional(
                    CONF_VERIFY_SSL, default=(user_input or {}).get(CONF_VERIFY_SSL, True)
                ): bool,
            }
        )
        return self.async_show_form(step_id="user", data_schema=schema, errors=errors)

    async def async_step_reauth(
        self, entry_data: Mapping[str, Any]
    ) -> ConfigFlowResult:
        """Start reauth when the key is rejected."""
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Ask for a new key."""
        entry = self._get_reauth_entry()
        errors: dict[str, str] = {}
        if user_input is not None:
            _, error = await _try(
                self.hass,
                entry.data[CONF_URL],
                user_input[CONF_API_KEY],
                entry.data.get(CONF_VERIFY_SSL, True),
            )
            if error:
                errors["base"] = error
            else:
                return self.async_update_reload_and_abort(
                    entry, data_updates={CONF_API_KEY: user_input[CONF_API_KEY]}
                )
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=vol.Schema({vol.Required(CONF_API_KEY): PASSWORD}),
            description_placeholders={"url": entry.data[CONF_URL]},
            errors=errors,
        )

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Change URL or key."""
        entry = self._get_reconfigure_entry()
        errors: dict[str, str] = {}
        if user_input is not None:
            verify = user_input.get(CONF_VERIFY_SSL, True)
            _, error = await _try(
                self.hass, user_input[CONF_URL], user_input[CONF_API_KEY], verify
            )
            if error:
                errors["base"] = error
            else:
                url = normalize_url(user_input[CONF_URL])
                await self.async_set_unique_id(url)
                self._abort_if_unique_id_mismatch(reason="different_server")
                return self.async_update_reload_and_abort(
                    entry,
                    data_updates={
                        CONF_URL: url,
                        CONF_API_KEY: user_input[CONF_API_KEY],
                        CONF_VERIFY_SSL: verify,
                    },
                )
        schema = vol.Schema(
            {
                vol.Required(CONF_URL, default=entry.data[CONF_URL]): str,
                vol.Required(CONF_API_KEY): PASSWORD,
                vol.Optional(
                    CONF_VERIFY_SSL, default=entry.data.get(CONF_VERIFY_SSL, True)
                ): bool,
            }
        )
        return self.async_show_form(
            step_id="reconfigure", data_schema=schema, errors=errors
        )


class KismetOptionsFlow(OptionsFlow):
    """Options: intervals, alert window, expected sources."""

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Single options step."""
        errors: dict[str, str] = {}
        entry = self.config_entry
        has_admin = bool(entry.data.get(CONF_ADMIN_KEY))
        if user_input is not None:
            new_admin = (user_input.pop(CONF_ADMIN_KEY, "") or "").strip()
            remove_admin = bool(user_input.pop(CONF_REMOVE_ADMIN_KEY, False))
            if new_admin and not remove_admin:
                error = await validate_admin_key(
                    self.hass,
                    entry.data[CONF_URL],
                    new_admin,
                    entry.data.get(CONF_VERIFY_SSL, True),
                )
                if error:
                    errors[CONF_ADMIN_KEY] = error
            try:
                user_input[CONF_OWN_BSSIDS] = sorted(
                    {normalize_mac(m) for m in user_input.get(CONF_OWN_BSSIDS, [])}
                )
            except ValueError:
                errors[CONF_OWN_BSSIDS] = "invalid_mac"
            user_input[CONF_OWN_ONLY_ALERTS] = sorted(
                {h.strip().upper() for h in user_input.get(CONF_OWN_ONLY_ALERTS, []) if h.strip()}
            )
            zones_text = user_input.get(CONF_SENSOR_ZONES, "") or ""
            try:
                parse_zones(zones_text)
            except ValueError:
                errors[CONF_SENSOR_ZONES] = "invalid_zones"
            user_input[CONF_SENSOR_ZONES] = zones_text.strip()
            if not errors:
                data = dict(entry.data)
                if remove_admin:
                    data.pop(CONF_ADMIN_KEY, None)
                elif new_admin:
                    data[CONF_ADMIN_KEY] = new_admin
                # The key lives in data, never in options; one update, one reload.
                self.hass.config_entries.async_update_entry(
                    entry, data=data, options=user_input
                )
                return self.async_create_entry(data=user_input)

        options = {**self.config_entry.options, **(user_input or {})}
        current = list(options.get(CONF_EXPECTED_SOURCES, []))
        names: set[str] = set(current)
        hosts: list[str] = []
        headers: set[str] = set(DEFAULT_OWN_ONLY_ALERTS)
        runtime = getattr(self.config_entry, "runtime_data", None)
        if runtime is not None and runtime.coordinator.data is not None:
            names.update(s.name for s in runtime.coordinator.data.sources.values())
            hosts = sorted(h.label for h in runtime.coordinator.data.hosts.values())
        if runtime is not None:
            headers.update(runtime.alert_headers)
        own_only = list(options.get(CONF_OWN_ONLY_ALERTS, DEFAULT_OWN_ONLY_ALERTS))
        headers.update(own_only)
        own_bssids = list(options.get(CONF_OWN_BSSIDS, []))

        schema = vol.Schema(
            {
                vol.Required(
                    CONF_SCAN_INTERVAL,
                    default=options.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL),
                ): selector.NumberSelector(
                    selector.NumberSelectorConfig(
                        min=MIN_SCAN_INTERVAL,
                        max=MAX_SCAN_INTERVAL,
                        step=1,
                        unit_of_measurement="s",
                        mode=selector.NumberSelectorMode.BOX,
                    )
                ),
                vol.Required(
                    CONF_ACTIVE_WINDOW,
                    default=options.get(CONF_ACTIVE_WINDOW, DEFAULT_ACTIVE_WINDOW),
                ): selector.NumberSelector(
                    selector.NumberSelectorConfig(
                        min=30,
                        max=3600,
                        step=1,
                        unit_of_measurement="s",
                        mode=selector.NumberSelectorMode.BOX,
                    )
                ),
                vol.Required(
                    CONF_MIN_SEVERITY,
                    default=options.get(CONF_MIN_SEVERITY, DEFAULT_MIN_SEVERITY),
                ): selector.SelectSelector(
                    selector.SelectSelectorConfig(
                        options=list(SEVERITY_LEVELS),
                        translation_key="severity",
                        mode=selector.SelectSelectorMode.DROPDOWN,
                    )
                ),
                vol.Optional(CONF_EXPECTED_SOURCES, default=current): selector.SelectSelector(
                    selector.SelectSelectorConfig(
                        options=sorted(names),
                        multiple=True,
                        custom_value=True,
                        mode=selector.SelectSelectorMode.LIST,
                    )
                ),
                vol.Required(
                    CONF_SOURCE_GRACE,
                    default=options.get(CONF_SOURCE_GRACE, DEFAULT_SOURCE_GRACE),
                ): selector.NumberSelector(
                    selector.NumberSelectorConfig(
                        min=0,
                        max=3600,
                        step=1,
                        unit_of_measurement="s",
                        mode=selector.NumberSelectorMode.BOX,
                    )
                ),
                vol.Optional(CONF_OWN_BSSIDS, default=own_bssids): selector.SelectSelector(
                    selector.SelectSelectorConfig(
                        options=own_bssids,
                        multiple=True,
                        custom_value=True,
                        mode=selector.SelectSelectorMode.LIST,
                    )
                ),
                vol.Optional(CONF_OWN_ONLY_ALERTS, default=own_only): selector.SelectSelector(
                    selector.SelectSelectorConfig(
                        options=sorted(headers),
                        multiple=True,
                        custom_value=True,
                        mode=selector.SelectSelectorMode.DROPDOWN,
                    )
                ),
                vol.Required(
                    CONF_INCIDENT_GAP,
                    default=options.get(CONF_INCIDENT_GAP, DEFAULT_INCIDENT_GAP),
                ): selector.NumberSelector(
                    selector.NumberSelectorConfig(
                        min=30,
                        max=3600,
                        step=1,
                        unit_of_measurement="s",
                        mode=selector.NumberSelectorMode.BOX,
                    )
                ),
                vol.Optional(
                    CONF_SENSOR_ZONES, default=options.get(CONF_SENSOR_ZONES, "")
                ): selector.TextSelector(selector.TextSelectorConfig(multiline=True)),
                # Admin key: never prefilled; empty keeps the current one.
                vol.Optional(CONF_ADMIN_KEY): PASSWORD,
                **(
                    {vol.Optional(CONF_REMOVE_ADMIN_KEY, default=False): bool}
                    if has_admin
                    else {}
                ),
                vol.Optional(
                    CONF_FOLLOW_INCIDENTS,
                    default=bool(options.get(CONF_FOLLOW_INCIDENTS, False)),
                ): bool,
                vol.Optional(
                    CONF_FOLLOWER_24,
                    default=options.get(CONF_FOLLOWER_24, DEFAULT_FOLLOWER_24),
                ): selector.SelectSelector(
                    selector.SelectSelectorConfig(
                        options=sorted(names | {DEFAULT_FOLLOWER_24}),
                        custom_value=True,
                        mode=selector.SelectSelectorMode.DROPDOWN,
                    )
                ),
                vol.Optional(
                    CONF_FOLLOWER_5,
                    default=options.get(CONF_FOLLOWER_5, DEFAULT_FOLLOWER_5),
                ): selector.SelectSelector(
                    selector.SelectSelectorConfig(
                        options=sorted(names | {DEFAULT_FOLLOWER_5}),
                        custom_value=True,
                        mode=selector.SelectSelectorMode.DROPDOWN,
                    )
                ),
                vol.Required(
                    CONF_LOCATION_MARGIN,
                    default=options.get(CONF_LOCATION_MARGIN, DEFAULT_LOCATION_MARGIN),
                ): selector.NumberSelector(
                    selector.NumberSelectorConfig(
                        min=1,
                        max=30,
                        step=1,
                        unit_of_measurement="dB",
                        mode=selector.NumberSelectorMode.BOX,
                    )
                ),
            }
        )
        return self.async_show_form(
            step_id="init",
            data_schema=schema,
            errors=errors,
            description_placeholders={
                "hosts": ", ".join(hosts) or "none yet",
                "admin": "set" if has_admin else "not set",
            },
        )


async def _try_led(hass: HomeAssistant, host: str, port: int, token: str) -> str | None:
    """One GET against the LED endpoint; returns an error key or None."""
    try:
        await async_validate_led(hass, host, port, token)
    except LedAuthError:
        return "led_token_rejected"
    except LedNoTokenError:
        return "led_no_token"
    except LedConnectionError:
        return "cannot_connect"
    except LedError:
        return "led_bad_reply"
    return None


def _led_host(value: str) -> str:
    host = (value or "").strip().removeprefix("http://").split("/", 1)[0]
    if not host or ":" in host or " " in host:
        raise ValueError(value)
    return host


class LedRingSubentryFlow(ConfigSubentryFlow):
    """Add or change a FlexHD LED ring (host, port, token, threat colours)."""

    def _host_taken(self, host: str, *, except_id: str | None = None) -> bool:
        entry = self._get_entry()
        return any(
            sub.subentry_type == SUBENTRY_LED
            and sub.subentry_id != except_id
            and sub.data.get(CONF_LED_HOST) == host
            for sub in entry.subentries.values()
        )

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> SubentryFlowResult:
        """Name, address and the sensor's token (``uci get wids_led.main.token``)."""
        errors: dict[str, str] = {}
        if user_input is not None:
            try:
                host = _led_host(user_input[CONF_LED_HOST])
            except ValueError:
                errors[CONF_LED_HOST] = "invalid_host"
            else:
                port = int(user_input.get(CONF_LED_PORT, DEFAULT_LED_PORT))
                if self._host_taken(host):
                    return self.async_abort(reason="already_configured")
                error = await _try_led(self.hass, host, port, user_input[CONF_LED_TOKEN])
                if error:
                    errors["base"] = error
                else:
                    return self.async_create_entry(
                        title=user_input[CONF_NAME],
                        data={
                            CONF_LED_HOST: host,
                            CONF_LED_PORT: port,
                            CONF_LED_TOKEN: user_input[CONF_LED_TOKEN],
                        },
                        unique_id=host,
                    )
        values = user_input or {}
        schema = vol.Schema(
            {
                vol.Required(CONF_NAME, default=values.get(CONF_NAME, "")): str,
                vol.Required(CONF_LED_HOST, default=values.get(CONF_LED_HOST, "")): str,
                vol.Required(
                    CONF_LED_PORT, default=values.get(CONF_LED_PORT, DEFAULT_LED_PORT)
                ): vol.All(vol.Coerce(int), vol.Range(min=1, max=65535)),
                vol.Required(CONF_LED_TOKEN): PASSWORD,
            }
        )
        return self.async_show_form(step_id="user", data_schema=schema, errors=errors)

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> SubentryFlowResult:
        """Change the address or token (blank keeps it), and the threat colours."""
        subentry = self._get_reconfigure_subentry()
        data = dict(subentry.data)
        errors: dict[str, str] = {}
        if user_input is not None:
            try:
                host = _led_host(user_input[CONF_LED_HOST])
            except ValueError:
                errors[CONF_LED_HOST] = "invalid_host"
            else:
                port = int(user_input[CONF_LED_PORT])
                token = user_input.get(CONF_LED_TOKEN) or data[CONF_LED_TOKEN]
                if self._host_taken(host, except_id=subentry.subentry_id):
                    return self.async_abort(reason="already_configured")
                error = await _try_led(self.hass, host, port, token)
                if error:
                    errors["base"] = error
                else:
                    new = {
                        **data,
                        CONF_LED_HOST: host,
                        CONF_LED_PORT: port,
                        CONF_LED_TOKEN: token,
                        CONF_THREAT_SCOPE: user_input[CONF_THREAT_SCOPE],
                        CONF_THREAT_BRIGHTNESS: int(user_input[CONF_THREAT_BRIGHTNESS]),
                    }
                    for level in LEVELS:
                        new[colour_key(level)] = [int(v) for v in user_input[colour_key(level)]]
                        new[blink_key(level)] = bool(user_input[blink_key(level)])
                    # The entry's update listener reloads it.
                    return self.async_update_and_abort(
                        self._get_entry(),
                        subentry,
                        title=user_input[CONF_NAME],
                        data=new,
                        unique_id=host,
                    )
        fields: dict[Any, Any] = {
            vol.Required(CONF_NAME, default=subentry.title): str,
            vol.Required(CONF_LED_HOST, default=data[CONF_LED_HOST]): str,
            vol.Required(
                CONF_LED_PORT, default=data.get(CONF_LED_PORT, DEFAULT_LED_PORT)
            ): vol.All(vol.Coerce(int), vol.Range(min=1, max=65535)),
            vol.Optional(CONF_LED_TOKEN): PASSWORD,
            vol.Required(
                CONF_THREAT_SCOPE, default=data.get(CONF_THREAT_SCOPE, SCOPE_PUSH)
            ): selector.SelectSelector(
                selector.SelectSelectorConfig(
                    options=SCOPES,
                    translation_key="threat_scope",
                    mode=selector.SelectSelectorMode.DROPDOWN,
                )
            ),
            vol.Required(
                CONF_THREAT_BRIGHTNESS,
                default=data.get(CONF_THREAT_BRIGHTNESS, DEFAULT_THREAT_BRIGHTNESS),
            ): selector.NumberSelector(
                selector.NumberSelectorConfig(
                    min=1, max=100, step=1, unit_of_measurement="%",
                    mode=selector.NumberSelectorMode.SLIDER,
                )
            ),
        }
        for level in LEVELS:
            rgb, blink = DEFAULT_THREAT_COLOURS[level]
            fields[vol.Required(colour_key(level), default=list(data.get(colour_key(level), rgb)))] = (
                selector.ColorRGBSelector()
            )
            fields[vol.Required(blink_key(level), default=data.get(blink_key(level), blink))] = bool
        return self.async_show_form(
            step_id="reconfigure", data_schema=vol.Schema(fields), errors=errors
        )


async def _try_detector(hass: HomeAssistant, host: str, port: int, token: str) -> str | None:
    """One GET against jamwatch's detector API; returns an error key or None."""
    try:
        await async_validate_detector(hass, host, port, token)
    except DetectorAuthError:
        return "detector_token_rejected"
    except DetectorNoTokenError:
        return "detector_no_token"
    except DetectorConnectionError:
        return "cannot_connect"
    except DetectorError:
        return "detector_bad_reply"
    return None


def _detector_schema(values: Mapping[str, Any], *, reconfigure: bool) -> vol.Schema:
    return vol.Schema(
        {
            vol.Required(CONF_NAME, default=values.get(CONF_NAME, "")): str,
            vol.Required(CONF_DETECTOR_HOST, default=values.get(CONF_DETECTOR_HOST, "")): str,
            vol.Required(
                CONF_DETECTOR_PORT,
                default=values.get(CONF_DETECTOR_PORT, DEFAULT_DETECTOR_PORT),
            ): vol.All(vol.Coerce(int), vol.Range(min=1, max=65535)),
            (vol.Optional if reconfigure else vol.Required)(CONF_DETECTOR_TOKEN): PASSWORD,
        }
    )


class JamDetectorSubentryFlow(ConfigSubentryFlow):
    """Add or change an ESP32-C5 jamming detector, reached through rf-jamwatch."""

    def _taken(self, unique_id: str, *, except_id: str | None = None) -> bool:
        return any(
            sub.subentry_type == SUBENTRY_DETECTOR
            and sub.subentry_id != except_id
            and sub.unique_id == unique_id
            for sub in self._get_entry().subentries.values()
        )

    async def _check(
        self, user_input: dict[str, Any], token: str, errors: dict[str, str], except_id=None
    ) -> tuple[str, int] | None:
        """(host, port) if the API answers with this token; fills errors otherwise."""
        try:
            host = _led_host(user_input[CONF_DETECTOR_HOST])
        except ValueError:
            errors[CONF_DETECTOR_HOST] = "invalid_host"
            return None
        port = int(user_input[CONF_DETECTOR_PORT])
        if self._taken(f"{host}:{port}", except_id=except_id):
            errors["base"] = "already_configured"
            return None
        error = await _try_detector(self.hass, host, port, token)
        if error:
            errors["base"] = error
            return None
        return host, port

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> SubentryFlowResult:
        """Name, the jamwatch host and port, and its API_TOKEN."""
        errors: dict[str, str] = {}
        if user_input is not None:
            token = user_input[CONF_DETECTOR_TOKEN]
            found = await self._check(user_input, token, errors)
            if found:
                host, port = found
                return self.async_create_entry(
                    title=user_input[CONF_NAME],
                    data={
                        CONF_DETECTOR_HOST: host,
                        CONF_DETECTOR_PORT: port,
                        CONF_DETECTOR_TOKEN: token,
                    },
                    unique_id=f"{host}:{port}",
                )
        return self.async_show_form(
            step_id="user",
            data_schema=_detector_schema(user_input or {}, reconfigure=False),
            errors=errors,
        )

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> SubentryFlowResult:
        """Change the name, address or token (blank keeps it)."""
        subentry = self._get_reconfigure_subentry()
        data = dict(subentry.data)
        errors: dict[str, str] = {}
        if user_input is not None:
            token = user_input.get(CONF_DETECTOR_TOKEN) or data[CONF_DETECTOR_TOKEN]
            found = await self._check(
                user_input, token, errors, except_id=subentry.subentry_id
            )
            if found:
                host, port = found
                return self.async_update_and_abort(
                    self._get_entry(),
                    subentry,
                    title=user_input[CONF_NAME],
                    data={
                        CONF_DETECTOR_HOST: host,
                        CONF_DETECTOR_PORT: port,
                        CONF_DETECTOR_TOKEN: token,
                    },
                    unique_id=f"{host}:{port}",
                )
        values = user_input or {CONF_NAME: subentry.title, **data}
        values = {k: v for k, v in values.items() if k != CONF_DETECTOR_TOKEN}
        return self.async_show_form(
            step_id="reconfigure",
            data_schema=_detector_schema(values, reconfigure=True),
            errors=errors,
        )
