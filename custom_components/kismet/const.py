"""Constants for the Kismet integration."""

from __future__ import annotations

from typing import Final

DOMAIN: Final = "kismet"

CONF_EXPECTED_SOURCES: Final = "expected_sources"
CONF_ACTIVE_WINDOW: Final = "active_window"
CONF_MIN_SEVERITY: Final = "min_severity"
CONF_SOURCE_GRACE: Final = "source_down_grace"
CONF_OWN_BSSIDS: Final = "own_bssids"
CONF_OWN_ONLY_ALERTS: Final = "own_only_alerts"
CONF_INCIDENT_GAP: Final = "incident_gap"
CONF_SENSOR_ZONES: Final = "sensor_zones"
CONF_LOCATION_MARGIN: Final = "location_margin"

DEFAULT_PORT: Final = 2501
DEFAULT_SCAN_INTERVAL: Final = 30
DEFAULT_ACTIVE_WINDOW: Final = 300
DEFAULT_MIN_SEVERITY: Final = "medium"
DEFAULT_SOURCE_GRACE: Final = 120
# Alert types that only matter when they involve one of your own BSSIDs; neighbors'
# networks raise them constantly.
DEFAULT_OWN_ONLY_ALERTS: Final = ("CHANCHANGE", "BEACONRATE", "PROBECHAN", "BCMWPSMONITOR")
DEFAULT_INCIDENT_GAP: Final = 300
DEFAULT_LOCATION_MARGIN: Final = 6

MIN_SCAN_INTERVAL: Final = 10
MAX_SCAN_INTERVAL: Final = 300

# Alerts missed while the eventbus was disconnected are replayed, but only this far back.
BACKFILL_WINDOW: Final = 15 * 60
# Window used for the alert-rate sensor.
ALERT_RATE_WINDOW: Final = 60 * 60

RECONNECT_MIN: Final = 1.0
RECONNECT_MAX: Final = 60.0
# A connection that stayed up this long resets the backoff.
RECONNECT_STABLE: Final = 60.0
WS_HEARTBEAT: Final = 30

EVENT_KISMET_ALERT: Final = "kismet_alert"
EVENT_KISMET_INCIDENT: Final = "kismet_incident"

INCIDENT_OPENED: Final = "opened"
INCIDENT_ESCALATED: Final = "escalated"
INCIDENT_CLOSED: Final = "closed"
INCIDENT_PHASES: Final = (INCIDENT_OPENED, INCIDENT_ESCALATED, INCIDENT_CLOSED)

# Kismet severity enum (alertracker.h, kis_alert_severity).
SEVERITY_MAP: Final[dict[int, str]] = {
    0: "info",
    5: "low",
    10: "medium",
    15: "high",
    20: "critical",
}
SEVERITY_LEVELS: Final[dict[str, int]] = {v: k for k, v in SEVERITY_MAP.items()}

# Grouping of alert headers into "active" binary sensors.
ACTIVE_GROUPS: Final[dict[str, frozenset[str]]] = {
    "evil_twin": frozenset({"APSPOOF", "DOT11CSASPOOF"}),
    "deauth": frozenset(
        {"DEAUTHFLOOD", "BCASTDISCON", "DEAUTHCODEINVALID", "DISCONCODEINVALID"}
    ),
    "channel_change": frozenset({"CHANCHANGE"}),
}
ACTIVE_ANY: Final = "any_alert"

EVENT_TYPE_OTHER: Final = "other"

NULL_MAC: Final = "00:00:00:00:00:00"
BROADCAST_MAC: Final = "FF:FF:FF:FF:FF:FF"
