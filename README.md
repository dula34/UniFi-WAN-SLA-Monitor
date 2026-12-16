# UniFi WAN SLA Monitor

[![hacs_badge](https://img.shields.io/badge/HACS-Custom-41BDF5.svg)](https://hacs.xyz)
[![Validate](https://github.com/dula34/UniFi-WAN-SLA-Monitor/actions/workflows/validate.yml/badge.svg)](https://github.com/dula34/UniFi-WAN-SLA-Monitor/actions/workflows/validate.yml)

Home Assistant custom integration that polls a **local UniFi OS gateway** (UDM / UDM Pro / UDM SE / UCG / UXG / Cloud Key with UniFi Network) and exposes the data from the UniFi *WAN port details* view as sensors — per WAN interface and per SLA verification server.

## Features

- Local polling only, no cloud
- Authentication with a **local UniFi OS user** (`/api/auth/login`, session cookie + CSRF, automatic re-login on 401/403) or an **API key** (`X-API-KEY`)
- One Home Assistant **device per WAN interface** (WAN1, WAN2, …)
- Sensors created **dynamically** – new WANs or new verification servers appear without a restart
- Defensive normalization across UniFi Network versions, every value shows its `source`
- Diagnostics download with all raw payloads (secrets / IPs / MACs redacted) to adapt to new schemas
- UI configuration, duplicate prevention, re-auth flow, options flow for the scan interval
- English and Slovak translations

## Sensors

Per WAN interface:

| Sensor | Unit | Notes |
|---|---|---|
| Connection state | `online` / `degraded` / `offline` | Attributes: health, ISP, interface, port, IPv4/IPv6, link speed, duplex, ISP capacity, active/failover, downtime events & seconds (24h) |
| SLA monitor | `passing` / `failing` | From UniFi's latest SLA evaluation. Attributes: `high_latency`, `packet_loss`, `wan_downtime`, `sla_verification_server`, failing servers |
| Latency | ms | |
| Packet loss | % | |
| Internet uptime 24h | % | |
| Download / Upload throughput | kbit/s | Display unit can be changed to Mbit/s in HA |
| Peak download / upload utilization 24h | % | UniFi peak rate vs. ISP capacity (attribute `peak_kbps`); falls back to locally observed peak |
| IPv4 address | – | Diagnostic, disabled by default |

Per SLA verification server (e.g. `Ping (ping.ui.com)`, `DNS (1.1.1.1)`):

| Sensor | Unit | Attributes |
|---|---|---|
| *&lt;server&gt;* latency | ms | `target`, `probe_type`, `status` |
| *&lt;server&gt;* availability | % | `target`, `probe_type`, `status` |

## Installation

### HACS (recommended)

1. HACS → ⋮ → **Custom repositories** → add `https://github.com/dula34/UniFi-WAN-SLA-Monitor`, category **Integration**.
2. Install **UniFi WAN SLA Monitor** and restart Home Assistant.

### Manual

Copy `custom_components/unifi_wan_sla` into `<config>/custom_components/` and restart Home Assistant.

## Configuration

**Settings → Devices & services → Add integration → UniFi WAN SLA Monitor**

| Field | Default | Description |
|---|---|---|
| Host | – | Gateway IP / hostname, e.g. `192.168.1.1` |
| Site | `default` | UniFi Network site |
| Authentication | Local user | `Local UniFi OS user` or `API key` |
| Verify SSL | off | Keep off for the self-signed gateway certificate |
| Scan interval | 30 s | 10–3600 s, changeable later in *Configure* |

**Local user:** create a local (non-SSO, no MFA) UniFi OS user with read-only access to UniFi Network.
**API key:** UniFi Network → Settings → Control Plane → Integrations → Create API key.

> Some legacy/v2 endpoints may not accept API keys on older UniFi Network versions. Missing optional endpoints are skipped automatically (see `endpoint_errors` in diagnostics); the local user mode gives the most complete data.

## Data sources

| Endpoint | Used for |
|---|---|
| `/proxy/network/api/s/{site}/stat/device` | WAN ports, IPs, link, throughput, `uptime_stats` (latency, verification servers from `alerting_monitors`), ISP (required) |
| `/proxy/network/v2/api/site/{site}/wan/load-balancing` | Failover / load-balancing state (optional) |
| `/proxy/network/v2/api/site/{site}/aggregated-dashboard` | 24h uptime, SLA evaluation history, downtime events, peak rates, ISP capacity (optional) |
| `/proxy/network/api/s/{site}/rest/networkconf` | WAN network name and ISP download/upload capacity (optional) |
| `/proxy/network/api/s/{site}/stat/health` | ISP name fallback (optional) |

Each sensor has a `source` attribute: `stat/device`, `v2`, `rest/networkconf`, `derived` (calculated from verification servers) or `observed` (rolling 24h peak measured by the integration).

## Icon

The integration ships its own icon and logo in `custom_components/unifi_wan_sla/brand/` (shown by Home Assistant 2026.3+). It is an original design in UniFi-like colors, not an Ubiquiti logo.

## Troubleshooting / adapting to new UniFi versions

1. **Download diagnostics:** Settings → Devices & services → UniFi WAN SLA Monitor → ⋮ → *Download diagnostics*. The file contains `schema` (key summary of every payload), `raw` payloads and the `normalized` result.
2. **Debug logging:**

   ```yaml
   logger:
     logs:
       custom_components.unifi_wan_sla: debug
   ```

   On the first poll the integration logs the gateway keys, `uptime_stats` structure and the source of every normalized value.
3. Field aliases live in `custom_components/unifi_wan_sla/normalizer.py` (`ALIASES`) – adding a new key name there is usually all that is needed. Please open an issue with the (redacted) diagnostics.

## Development

```bash
python -m venv venv && . venv/bin/activate
pip install -r requirements_test.txt
pytest
```

## License

MIT
