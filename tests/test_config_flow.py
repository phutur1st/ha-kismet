"""Config, reauth, reconfigure and options flow tests."""

from __future__ import annotations

from homeassistant import config_entries
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.kismet.api import (
    KismetAuthError,
    KismetConnectionError,
    KismetNotKismetError,
)
from custom_components.kismet.const import (
    CONF_ACTIVE_WINDOW,
    CONF_EXPECTED_SOURCES,
    CONF_MIN_SEVERITY,
    CONF_SOURCE_GRACE,
    DOMAIN,
)

from .conftest import TEST_KEY, TEST_URL, FakeKismet

USER_INPUT = {"url": "192.0.2.10", "api_key": TEST_KEY, "verify_ssl": True}


async def test_user_flow(
    hass: HomeAssistant, kismet: FakeKismet, mock_setup_entry
) -> None:
    """A readonly key creates an entry with a normalized URL."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": config_entries.SOURCE_USER}
    )
    assert result["type"] is FlowResultType.FORM
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "Kismet"
    assert result["data"] == {"url": TEST_URL, "api_key": TEST_KEY, "verify_ssl": True}
    assert result["result"].unique_id == TEST_URL
    assert len(mock_setup_entry.mock_calls) == 1


@pytest.mark.parametrize(
    ("error", "admin", "url", "expected"),
    [
        (KismetAuthError("401"), False, "192.0.2.10", "invalid_auth"),
        (KismetConnectionError("down"), False, "192.0.2.10", "cannot_connect"),
        (KismetNotKismetError("nope"), False, "192.0.2.10", "not_kismet"),
        (RuntimeError("boom"), False, "192.0.2.10", "unknown"),
        (None, True, "192.0.2.10", "admin_key"),
        (None, False, "ftp://192.0.2.10", "invalid_url"),
    ],
)
async def test_user_flow_errors(
    hass: HomeAssistant,
    kismet: FakeKismet,
    mock_setup_entry,
    error,
    admin,
    url,
    expected,
) -> None:
    """Errors are shown and the flow recovers."""
    kismet.status_error = error
    kismet.admin = admin
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": config_entries.SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**USER_INPUT, "url": url}
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": expected}

    kismet.status_error = None
    kismet.admin = False
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY


async def test_user_flow_already_configured(
    hass: HomeAssistant, kismet: FakeKismet, config_entry: MockConfigEntry
) -> None:
    """The same server cannot be added twice."""
    config_entry.add_to_hass(hass)
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": config_entries.SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**USER_INPUT, "url": "http://192.0.2.10:2501/"}
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


async def test_reauth_flow(
    hass: HomeAssistant,
    kismet: FakeKismet,
    config_entry: MockConfigEntry,
    mock_setup_entry,
) -> None:
    """Reauth replaces only the key."""
    config_entry.add_to_hass(hass)
    result = await config_entry.start_reauth_flow(hass)
    assert result["step_id"] == "reauth_confirm"

    kismet.status_error = KismetAuthError("401")
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"api_key": "still-wrong"}
    )
    assert result["errors"] == {"base": "invalid_auth"}

    kismet.status_error = None
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"api_key": "new-test-key"}
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reauth_successful"
    assert config_entry.data["api_key"] == "new-test-key"
    assert config_entry.data["url"] == TEST_URL


async def test_reconfigure_flow(
    hass: HomeAssistant,
    kismet: FakeKismet,
    config_entry: MockConfigEntry,
    mock_setup_entry,
) -> None:
    """Reconfigure keeps the entry; a different server is refused."""
    config_entry.add_to_hass(hass)
    result = await config_entry.start_reconfigure_flow(hass)
    assert result["step_id"] == "reconfigure"

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {"url": "http://192.0.2.99:2501", "api_key": TEST_KEY, "verify_ssl": True},
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "different_server"

    result = await config_entry.start_reconfigure_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {"url": TEST_URL, "api_key": "rotated-test-key", "verify_ssl": False},
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    assert config_entry.data["api_key"] == "rotated-test-key"
    assert config_entry.data["verify_ssl"] is False


async def test_options_flow(
    hass: HomeAssistant, kismet: FakeKismet, config_entry: MockConfigEntry
) -> None:
    """Options offer the live source names and are saved."""
    config_entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(config_entry.entry_id)
    await hass.async_block_till_done()

    result = await hass.config_entries.options.async_init(config_entry.entry_id)
    assert result["type"] is FlowResultType.FORM
    schema = result["data_schema"].schema
    key = next(k for k in schema if k == CONF_EXPECTED_SOURCES)
    offered = schema[key].config["options"]
    assert offered == ["fhd-24", "fhd-5", "fhd2-24", "fhd2-5", "u6l-24", "u6l-5"]

    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        {
            "scan_interval": 45,
            CONF_ACTIVE_WINDOW: 120,
            CONF_MIN_SEVERITY: "high",
            CONF_EXPECTED_SOURCES: ["u6l-24", "fhd-5"],
            CONF_SOURCE_GRACE: 60,
        },
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    assert config_entry.options[CONF_EXPECTED_SOURCES] == ["u6l-24", "fhd-5"]
    # Reloaded with the new options.
    assert config_entry.runtime_data.hub.window == 120

    assert await hass.config_entries.async_unload(config_entry.entry_id)
