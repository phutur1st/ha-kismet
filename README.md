# Kismet WIDS for Home Assistant

A read-only Home Assistant integration for a [Kismet](https://www.kismetwireless.net/)
wireless IDS server and its remote capture sensors.

- Live alerts over Kismet's eventbus websocket (no polling delay), as a `kismet_alert` bus
  event and an `event` entity.
- Self-clearing **Evil twin active**, **Deauth attack active**, **Channel change active**
  and **Any alert active** binary sensors.
- One device per remote sensor host, grouped automatically from the datasource data, with
  running, packets/min, channel and last-error entities for each datasource.
- A server device with device count, alert rate, start time and eventbus connectivity.
- Repairs issues when a datasource you expect to be up is down.
- Diagnostics download with the API key redacted.

Tested against Kismet **2026-10-R1** and Home Assistant **2026.10**.

## Install (HACS custom repository)

1. In HACS, open the menu (⋮) → **Custom repositories**.
2. Add `https://github.com/phutur1st/ha-kismet` with type **Integration**.
3. Install **Kismet WIDS** and restart Home Assistant.

Manual install: copy `custom_components/kismet` into your `config/custom_components/`
and restart.

## Set up

1. In Kismet, create an API key with the **`readonly`** role:
   *Settings → API Keys → Create*, role `readonly`. The integration refuses `admin` keys.
   It only reads.
2. In Home Assistant: **Settings → Devices & services → Add integration → Kismet WIDS**.
3. Enter the Kismet URL (for example `http://192.168.1.10:2501`) and the key.

The key is sent only as the `KISMET` cookie, never in a URL. If Kismet later rejects it,
Home Assistant asks you to re-authenticate. You can change the URL or key with
**Reconfigure**.

### Options

| Option | Default | Meaning |
|---|---|---|
| Polling interval | 30 s | How often status and datasources are read (alerts are pushed and don't wait for it) |
| Alert active window | 300 s | How long a matching alert keeps an "… active" sensor on |
| Minimum severity | medium | Threshold for **Any alert active** |
| Expected datasources | none | Raise a Repairs issue when one of these is missing or down |
| Grace period | 120 s | How long a datasource may be down before the issue appears |

## Entities

**Server device**

| Entity | Notes |
|---|---|
| Devices | `kismet.system.devices.count` |
| Alert rate | Alerts in the last hour, from the eventbus |
| Started | Server start time (timestamp) |
| Eventbus | Websocket connectivity (diagnostic) |
| Memory | Kismet RSS (diagnostic, disabled by default) |
| Alert | `event` entity; `event_type` is the lowercased alert header (`apspoof`, `deauthflood`, …) or `other` |
| Evil twin active | `APSPOOF`, `DOT11CSASPOOF` |
| Deauth attack active | `DEAUTHFLOOD`, `BCASTDISCON`, `DEAUTHCODEINVALID`, `DISCONCODEINVALID` |
| Channel change active | `CHANCHANGE` |
| Any alert active | Any alert at or above the minimum severity |

**Per datasource** (on its sensor host's device): *running* (connectivity), *packets*
(packets in the last minute), *channel* (or `hopping`), *last error* (diagnostic).

Sensor hosts are grouped by the remote capture IP Kismet reports. The device is named
after the common prefix of its datasource names (`u6l-24` + `u6l-5` → `u6l`).

## The `kismet_alert` event

```yaml
event_type: kismet_alert
data:
  entry_id: 01J...
  header: APSPOOF
  class: SPOOF
  severity: high            # info / low / medium / high / critical
  severity_level: 15        # Kismet's 0 / 5 / 10 / 15 / 20
  text: "Unauthorized device ... advertising for SSID ..."
  transmitter_mac: "02:00:00:00:00:AA"
  source_mac: "02:00:00:00:00:AA"
  dest_mac: "FF:FF:FF:FF:FF:FF"
  other_mac: null
  channel: "6"
  frequency_mhz: 2437.0
  channel_from_device: false  # true when looked up from the transmitter (see below)
  timestamp: "2026-12-01T12:00:00.123456+00:00"
  hash: 3735928559
  backfilled: false         # true when replayed after a websocket reconnect
```

Example automation:

```yaml
automation:
  - alias: Kismet high-severity alert
    triggers:
      - trigger: event
        event_type: kismet_alert
    conditions:
      - condition: template
        value_template: "{{ trigger.event.data.severity in ['high', 'critical'] and not trigger.event.data.backfilled }}"
    actions:
      - action: notify.notify
        data:
          title: "Kismet: {{ trigger.event.data.header }}"
          message: "{{ trigger.event.data.text }}"
```

Kismet takes an alert's channel from the beacon's DS Parameter Set tag, which 5 GHz
beacons usually leave out, so alerts about 5 GHz APs arrive with channel 0 and no
frequency. The integration then looks up the transmitter's device record
(`/devices/by-mac/<mac>/devices.json`, readonly) and uses its current channel and
frequency, with `channel_from_device: true`. Lookups are cached per MAC for 60 s. If the
lookup fails, `channel` stays `null`.

If the websocket drops, the integration reconnects with exponential backoff (1 s up to
60 s). It then replays alerts it missed during the outage, up to 15 minutes back, with
`backfilled: true` and duplicates removed.

## Development

```bash
uv venv --python 3.14 && uv pip install -r requirements_test.txt
.venv/bin/python -m pytest
```

The tests use fixture JSON with fake keys and documentation-range IPs. They never contact a
real server. The design and the checked Kismet endpoint list are in
[docs/design.md](docs/design.md).

## Roadmap

Phase 2 (not implemented): an optional second key with the Kismet `admin` role for
pausing and resuming datasources and for locking a channel or resuming hopping. See
docs/design.md §9.

## License

MIT
