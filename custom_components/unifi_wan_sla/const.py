"""Constants for the UniFi WAN SLA Monitor integration."""

from __future__ import annotations

from typing import Final

DOMAIN: Final = "unifi_wan_sla"
MANUFACTURER: Final = "Ubiquiti"

# Config entry keys
CONF_HOST: Final = "host"
CONF_SITE: Final = "site"
CONF_AUTH_TYPE: Final = "auth_type"
CONF_USERNAME: Final = "username"
CONF_PASSWORD: Final = "password"
CONF_API_KEY: Final = "api_key"
CONF_VERIFY_SSL: Final = "verify_ssl"
CONF_SCAN_INTERVAL: Final = "scan_interval"

# Authentication modes
AUTH_LOCAL_USER: Final = "local_user"
AUTH_API_KEY: Final = "api_key"
AUTH_TYPES: Final = (AUTH_LOCAL_USER, AUTH_API_KEY)

# Defaults
DEFAULT_SITE: Final = "default"
DEFAULT_SCAN_INTERVAL: Final = 30
DEFAULT_VERIFY_SSL: Final = False
MIN_SCAN_INTERVAL: Final = 10
MAX_SCAN_INTERVAL: Final = 3600
REQUEST_TIMEOUT: Final = 15

# UniFi OS endpoints
PATH_LOGIN: Final = "/api/auth/login"
PATH_DEVICES: Final = "/proxy/network/api/s/{site}/stat/device"
PATH_HEALTH: Final = "/proxy/network/api/s/{site}/stat/health"
PATH_NETWORKCONF: Final = "/proxy/network/api/s/{site}/rest/networkconf"
PATH_LOAD_BALANCING: Final = "/proxy/network/v2/api/site/{site}/wan/load-balancing"
PATH_DASHBOARD: Final = "/proxy/network/v2/api/site/{site}/aggregated-dashboard"
DASHBOARD_HISTORY_SECONDS: Final = 86400

# Raw payload keys (used in coordinator data + diagnostics)
RAW_DEVICES: Final = "stat_device"
RAW_HEALTH: Final = "stat_health"
RAW_NETWORKCONF: Final = "rest_networkconf"
RAW_LOAD_BALANCING: Final = "v2_wan_load_balancing"
RAW_DASHBOARD: Final = "v2_aggregated_dashboard"

# Derived-value thresholds, only used when UniFi does not report the value itself.
# A verification server below this availability marks the SLA as failing.
SLA_FALLBACK_MIN_AVAILABILITY: Final = 95.0
# A verification server below this availability is reported as "degraded".
PROBE_DEGRADED_AVAILABILITY: Final = 99.0
# Rolling window for locally observed peak throughput.
PEAK_WINDOW_SECONDS: Final = 86400

# Normalized state values
STATUS_ONLINE: Final = "online"
STATUS_DEGRADED: Final = "degraded"
STATUS_OFFLINE: Final = "offline"
STATUS_OPTIONS: Final = [STATUS_ONLINE, STATUS_DEGRADED, STATUS_OFFLINE]

HEALTH_HEALTHY: Final = "healthy"
HEALTH_DEGRADED: Final = "degraded"

SLA_PASSING: Final = "passing"
SLA_FAILING: Final = "failing"
SLA_OPTIONS: Final = [SLA_PASSING, SLA_FAILING]
