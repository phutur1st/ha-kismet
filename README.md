# Kismet WIDS for Home Assistant

A read-only Home Assistant integration for a [Kismet](https://www.kismetwireless.net/)
wireless IDS server and its remote capture sensors.

- Live alerts over Kismet's eventbus websocket (no polling delay), as a `kismet_alert` bus
  event and an `event` entity.
- Alerts grouped into **incidents** per transmitter (`kismet_incident` event), so one
  attack tool is one notification, not one per alert type.
- Optional **neighbor filter**: alert types like CHANCHANGE only count when they involve
  your own BSSIDs.
- Optional **rough location**: which end of the place hears the transmitter best.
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
| Own BSSIDs | none | Your access points' MACs. The neighbor filter is off while this is empty |
| Own-only alert types | CHANCHANGE, BEACONRATE, PROBECHAN, BCMWPSMONITOR | Alert types that only count when they involve one of your BSSIDs |
| Incident gap | 300 s | An incident closes after this long without alerts from its transmitter |
| Sensor zones | none | `name: zone` lines mapping sensor hosts or datasources to zones; empty turns location off |
| Location margin | 6 dB | How much stronger the best zone must be to be named |

## Entities

**Server device**

| Entity | Notes |
|---|---|
| Devices | `kismet.system.devices.count` |
| Alert rate | Alerts in the last hour, from the eventbus, neighbor alerts excluded (`neighbor_rate` attribute) |
| Open incidents | Incidents still open; `incidents` attribute lists up to 10 summaries |
| Started | Server start time (timestamp) |
| Eventbus | Websocket connectivity (diagnostic) |
| Memory | Kismet RSS (diagnostic, disabled by default) |
| Alert | `event` entity; `event_type` is the lowercased alert header (`apspoof`, `deauthflood`, …) or `other`. Neighbor alerts don't update it |
| Incident | `event` entity; `event_type` is `opened`, `escalated` or `closed` |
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
  own_network: false        # names one of your own BSSIDs
  neighbor: false           # own-only type about someone else's network
  incident_id: 0200000000aa-1764590400   # null for neighbor alerts
  location: server end      # null unless sensor zones are set
  location_margin_db: 14.0
  signals: {"u6l-5": -48, "fhd2-5": -62}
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

### Neighbor filter

Nearby networks raise CHANCHANGE, BEACONRATE (Wi-Fi Aware discovery beacons are rated
high), PROBECHAN and BCMWPSMONITOR all day. Set **Own BSSIDs** and those types only count
when one of the alert's MACs is yours. The others still fire `kismet_alert` with
`neighbor: true`, but don't switch sensors on, open incidents, count toward the alert
rate or update the Alert event entity. Other alert types are never treated as neighbor
noise.

### Incidents

Alerts from one transmitter belong to one incident until it has been quiet for the
incident gap. `kismet_incident` fires with `phase`:

- `opened` on its first alert,
- `escalated` when its highest severity rises, or when it first involves one of your
  own BSSIDs (`escalation` says which: `severity` or `own_network`),
- `closed` after the gap, with the final summary.

```yaml
event_type: kismet_incident
data:
  entry_id: 01J...
  phase: opened
  incident_id: 0200000000aa-1764590400
  transmitter: "02:00:00:00:00:AA"
  types: [DEAUTHFLOOD, DOT11CSASPOOF]
  count: 4
  first: "2026-12-01T12:00:00.123456+00:00"
  last: "2026-12-01T12:00:31.123456+00:00"
  severity: high
  severity_level: 15
  targets: ["02:00:00:00:00:C1"]   # dest/other MACs, broadcast left out, up to 10
  channels: ["11"]
  own_network: false
  escalation: null          # on escalated: severity / own_network
  location: bedroom end
  location_margin_db: 9.0
  signals: {"fhd2-5": -51, "u6l-5": -60}
  last_text: "..."
  backfilled: false
```

After a restart, the last hour of alerts rebuilds open incidents without firing
`opened` again. A tool that changes MAC during an attack shows up as one incident per
MAC.

### Rough location

Needs Kismet to keep per-datasource signal: `keep_per_datasource_stats=true` in
`kismet_site.conf`. Without it every reading is empty and `location` is `unknown`.

Map sensor hosts (or single datasources) to zones in **Sensor zones**, one per line or separated by commas:

```text
u6l: server end
fhd: server end
fhd2: bedroom end
```

For each alert the integration reads the transmitter's device record, takes each
datasource's last signal if it heard the transmitter within 60 s of the alert, and keeps
the strongest per zone. If the best zone leads the next by the margin, `location` names
it; otherwise it is `between A and B`. `A only` means one zone heard it, and `unknown`
means none did. The radios aren't calibrated against each other, so this says which
end, not how far.

If an attacker spoofs your AP's BSSID, Kismet merges both into one device record and the
location blends the two.

### Channels

Kismet takes an alert's channel from the beacon's DS Parameter Set tag, which 5 GHz
beacons usually leave out, so alerts about 5 GHz APs arrive with channel 0 and no
frequency. The integration then looks up the transmitter's device record
(`/devices/by-mac/<mac>/devices.json`, readonly) and uses its current channel and
frequency, with `channel_from_device: true`. Lookups are cached per MAC for 60 s and
skipped for neighbor alerts. If the lookup fails, `channel` stays `null`.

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
