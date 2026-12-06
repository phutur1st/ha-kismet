<img src="docs/logo.svg" alt="" width="96" align="right">

# Kismet WIDS for Home Assistant

A Home Assistant integration for a [Kismet](https://www.kismetwireless.net/) wireless
IDS server and its remote capture sensors. It reads with a `readonly` key. An optional
second key with the `admin` role adds channel control and packet captures.

- Live alerts over Kismet's eventbus websocket (no polling delay), as a `kismet_alert` bus
  event and an `event` entity.
- Alerts grouped into **incidents** per transmitter (`kismet_incident` event), so one
  attack tool is one notification, not one per alert type.
- Optional **neighbor filter**: alert types like CHANCHANGE only count when they involve
  your own BSSIDs.
- Optional **rough location**: which end of the place hears the transmitter best.
- Self-clearing **Evil twin active**, **Deauth attack active**, **Channel change active**,
  **Jamming active** and **Any alert active** binary sensors.
- One device per remote sensor host, grouped automatically from the datasource data, with
  running, packets/min, channel and last-error entities for each datasource.
- A server device with device count, alert rate, start time and eventbus connectivity.
- Repairs issues when a datasource you expect to be up is down.
- Optional, with an admin key: **lock a radio on a channel**, **capture packets** from
  Kismet's ring buffer, **watch a MAC**, and **follow incidents** automatically.
- Optional: **FlexHD LED rings** showing the threat level, and an **ESP32-C5 jamming
  detector** with its per-band state, events and settings.
- Diagnostics download with the API keys redacted.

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
| Jamming active | `RFJAMMING`, raised by the HackRF jamming watch (`rf-jamwatch` in the Kismet stack); stays off without it |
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

### Activity details

Alerts and incidents are described for the logbook. In an Alert or Incident activity's
details, **What happened** shows a one-line summary: the alert type and severity (or the
incident's phase, alert types and count), the transmitter and the nearest zone. The full
text is on the `kismet_alert` / `kismet_incident` row in the Activity panel. This only
applies to activity recorded with 0.4.0 or later.

### Neighbor filter

Nearby networks raise CHANCHANGE, BEACONRATE (Wi-Fi Aware discovery beacons are rated
high), PROBECHAN and BCMWPSMONITOR all day. Set **Own BSSIDs** and those types only count
when one of the alert's MACs is yours. The others fire `kismet_neighbor_alert` (same
data, `neighbor: true`) instead of `kismet_alert`, and don't switch sensors on, open incidents, count toward the alert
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
  transmitters: ["02:00:00:00:00:AA"]   # more than one for an attack on several own BSSIDs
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
  capture_label: null       # set once a capture was taken for this incident
  location: bedroom end
  location_margin_db: 9.0
  signals: {"fhd2-5": -51, "u6l-5": -60}
  last_text: "..."
  backfilled: false
```

One tool often hits several of your access points at once, spoofing each BSSID. So an
alert that involves your own network, from a transmitter with no open incident, joins an
open own-network incident that had an alert in the last 60 seconds instead of opening a
new one. Its MAC is added to `transmitters`; `transmitter` stays the first. Other
transmitters always get their own incident.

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

## Admin key: channel control and captures (optional)

Everything above works with the `readonly` key. To also lock radios and capture
packets, create a second Kismet API key with the **`admin`** role (for example named
`ha-control`) and enter it in the integration's options under **Admin key**. It's
checked against `/session/check_login`, stored in the config entry's data (never in
options) and redacted from diagnostics. Leave the field empty to keep the current key,
or tick **Remove the admin key** to take it out.

**Kismet has no narrower role:** anyone who gets this key out of Home Assistant's
storage or a backup has full control of Kismet. The integration only ever calls these
endpoints with it:

| Endpoint | Used for |
|---|---|
| `/datasource/by-uuid/<uuid>/set_channel.cmd` | lock a channel |
| `/datasource/by-uuid/<uuid>/set_hop.cmd` | resume hopping |
| `/devices/alerts/mac/<found/lost/both>/<add/remove>.cmd` | MAC watch list |
| `/logging/pcapng_ring/snapshot/<label>.cmd` | packet capture |
| `/logging/pcapng_ring/delete/<label>.cmd` | delete a capture (needs a patched Kismet, see below) |

Captures need Kismet's `pcapng_ring` log enabled (`log_types=kismet,pcapng_ring`). A
capture saves the ring (the last few minutes of packets from all sources) plus the next
N seconds, at most 60, as `pre.pcapng` and `post.pcapng` in
`<pcapng_ring_persist_dir>/<label>/` on the Kismet server.

### Actions

| Action | Fields |
|---|---|
| `kismet.lock_channel` | `datasource` (name, e.g. `fhd-5`), `channel`, `duration` (30–3600 s, default 600) |
| `kismet.resume_hop` | `datasource` |
| `kismet.capture` | `label` (optional), `post_seconds` (1–60, default 30), `mac` (up to 4 transmitters to copy into HA, see below). Optionally either `incident_id` (follow that open incident: lock its follower radio and label the capture with it; only captures if it has closed) or `datasource` + `channel` to lock first. Returns the file paths as a response. |
| `kismet.watch_mac` / `kismet.unwatch_mac` | `mac`, `type` (`found`, `lost` or `both`). Kismet raises DEVICEFOUND/DEVICELOST; the list lasts until Kismet restarts |

Every lock expires. Hopping is restored when the lock ends, when the integration
unloads, and at startup for any lock an earlier run left behind (recorded in HA
storage).

### Copies in Home Assistant

Kismet keeps the full snapshot on its own server and has no endpoint to download it.
So while a capture runs, the integration also records each transmitter's live traffic
for the same post window, using Kismet's readonly per-device stream
(`/devices/pcap/by-key/<key>/packets.pcapng`, readonly key). The copies land in HA's
media folder:

```text
<media>/kismet/<label>/<mac>.pcapng
```

If HA can't write to its media folder (common with container installs, where `/media`
is mounted read-only or owned by another user), the copies go to
`<config>/kismet_captures/` instead. The folder is chosen at startup, and the media
browser lists whichever one is in use. If no folder is writable, captures still work on
the Kismet server, without copies.

- Captures for an incident (button, notification, Follow incidents, or `incident_id`)
  copy all of its `transmitters`; `kismet.capture` copies the MACs in `mac`.
- Up to 4 transmitters and 100 MB per file. Folders older than 14 days are removed at
  the next capture.
- The paths are in the action response, the `kismet_capture` event and the Last capture
  sensor as `ha_files`.
- The copy only has traffic from the trigger onward. The minutes before it are only in
  the server snapshot (`pre.pcapng`).
- Download them from the **Kismet captures** dashboard card (below). They're also
  listed under **Media → Kismet captures**, one folder per capture, but the media panel
  can only play items, so the files there aren't clickable.

### Captures card

The integration ships a dashboard card and loads it automatically, with no resource to
add:

```yaml
type: custom:kismet-captures-card
title: Captures                                   # optional
limit: 10                                         # optional, newest captures shown
entity: sensor.<server>_last_capture              # optional, refresh when it changes
```

It lists the newest captures with each transmitter's file and size, a **Download**
button per file and a **Delete** button per capture.

- The list comes from the websocket command `kismet/captures`.
- Each download asks HA to sign the file's URL for 60 seconds (`auth/sign_path`).
- Both the list and the files (`/api/kismet/captures/<label>/<file>`) are for admin
  users only.
- **Delete** asks for confirmation in the card, then (websocket `kismet/delete_capture`,
  admin only) deletes Kismet's snapshot on the server and HA's copy. It can't be undone.
  A `kismet_capture` event with `action: deleted` records it, in the user's context.

Stock Kismet (2026-10-R1) has no route to delete a saved snapshot; only its own prune
removes them (`pcapng_ring_persist_max_age_days`, default 14). The delete route
`POST /logging/pcapng_ring/delete/<label>.cmd` comes from a small patch to the Kismet
build (in phutur1st/compose, `hlos/kismet/patches/`). Without it, or without an admin
key, Delete removes HA's copy only and the card says Kismet's copy is still there.

### Entities (only with an admin key)

- **Lock and capture** button: locks the follower radio on the newest open incident's
  channel until the incident closes, and takes a capture labelled with the incident id.
  With no open incident it only takes a capture.
- **Last capture** sensor: time of the last capture, with `label`, `pre_path`,
  `post_path` and `incident_id`.
- Per datasource: **… channel locked** (with `channel`, `until`, `reason`) and a
  **… resume hopping** button.

### Follow incidents

With **Follow incidents** on (off by default), an incident that is high or above, or
medium and above while involving your own network (the same rule as the example push
automation), makes the integration:

1. lock the follower radio for the incident's band (**2.4 GHz follower**, default
   `fhd-24`; **5 GHz follower**, default `fhd-5`) on the incident's channel,
2. take a capture labelled with the incident id; the incident's later events carry it
   as `capture_label`,
3. resume hopping when the incident closes (or after an hour at most).

Each incident is followed once. A `kismet_capture` event fires for every capture
(`action: saved`) and every delete (`action: deleted`, with `kismet` and `ha_deleted`):

```yaml
event_type: kismet_capture
data:
  action: saved
  label: 9041b2e6075f-1796216141-20261202-135500
  pre_path: /data/captures/9041b2e6075f-1796216141-20261202-135500/pre.pcapng
  post_path: /data/captures/9041b2e6075f-1796216141-20261202-135500/post.pcapng
  post_seconds: 30
  reason: incident          # incident / button / manual
  incident_id: 9041b2e6075f-1796216141
  ha_files: [/media/kismet/9041b2e6075f-1796216141-20261202-135500/9041b2e6075f.pcapng]
```

## FlexHD LED rings (optional)

The WIDS FlexHD sensor image (hom3lab-infra `nodes/wids-sensors`, "FlexHD LED ring")
serves the ring's colour at `http://<sensor>:8099/cgi-bin/led`. Each ring is added under
the Kismet entry: **Settings → Devices & services → Kismet → Add LED ring**.

**Adding a ring**

- Enter a name, the sensor's address (port 8099) and its token. Read the token on the sensor
  with `uci get wids_led.main.token`.
- The form checks the token with one request.
- The token is stored in HA only. It's never logged, never in attributes, and redacted
  in diagnostics.

**Entities per ring** (its own device)

| Entity | What it does |
| --- | --- |
| Light | On/off, colour, brightness (brightness scales the colour before it's sent) |
| Mode (select) | `off` / `manual` / `threat` |
| Capture down (diagnostic) | On while the sensor's capture processes are down. The ring then blinks blue by itself |

**Modes**

- **`off`** keeps the ring dark.
  - Turning the light off sets `off`, and threat mode never overrides it, even for a
    critical incident.
  - Turning the light on without a colour goes back to the previous mode.
  - For a night schedule, switch the mode `off` at night and `threat` in the morning, or
    use the light's off/on.
- **`manual`** shows the light's colour. Setting a colour or brightness switches to it.
- **`threat`** shows the worst open incident.
  - By default only incidents that would notify your phone count: high or critical
    anywhere, or medium on your network.
  - Colours: dim green when calm, amber for medium, orange for high, blinking red for
    critical.
  - The colours, a separate threat brightness, and which incidents count are set per ring
    under **Reconfigure**.

**Syncing**

- HA reads each ring every 30 s and sends its colour again if the sensor holds something
  else. A rebooted sensor, which forgets its colour, is back within 30 s.
- If the token is rejected, or the sensor has none, the light and sensor become
  unavailable and a repair issue says how to fix it. The mode stays usable, so schedules
  keep working.

## ESP32-C5 jamming detector (optional)

An ESP32-C5 running [ESP-WiFi-Jam-Detector](https://github.com/TheDigital1/ESP-WiFi-Jam-Detector)
(headless on a Seeed XIAO ESP32-C5) plugs into the Kismet server, where rf-jamwatch reads
it over USB and raises Kismet's `RFJAMMING` alert (the **Jamming active** sensor).
jamwatch also serves the board's state and takes commands on a token-protected API
(kismet-wids `stack/README.md`, "Home Assistant"), so the board shows up here as its own
device, with no MQTT broker: **Settings → Devices & services → Kismet → Add jamming
detector**.

**Adding a detector**

- Enter a name, the host and port where jamwatch's API is published (Compose default
  2502), and its `API_TOKEN` (`JAMWATCH_API_TOKEN` in Compose).
- The form checks the token with one request.
- The token is stored in HA only. It's never logged, never in attributes, and redacted
  in diagnostics.

**Entities per detector** (its own device; `<band>` is 2.4 GHz and 5 GHz)

| Entity | What it shows or does |
| --- | --- |
| `<band>` alarm | On while the board has the band in ALARM. Kismet's RFJAMMING waits until an ALARM has held 30 s; this follows the board at once |
| `<band>` state | `learning`, `normal`, `suspect`, `alarm`, or `off` when the band isn't scanned |
| `<band>` kind | Which detector raised it: `wideband`, `swept`, `narrowband`, `pulsed`, or `none` |
| `<band>` floor rise | Median noise-floor rise over the learned baseline, dB (unknown while learning) |
| `<band>` occupancy | Occupancy from the latest sweep, % |
| `<band>` alarms since boot | Count of ALARMs |
| `<band>` state change (event) | Fires on each state change, with `from`, `kind` and `floor_db` |
| `<band>` clipping, learning (diagnostic) | Receiver clipping %, baseline learning progress % |
| Connected (diagnostic) | jamwatch is talking to the board |
| Uptime (diagnostic, disabled) | Seconds since the board booted |
| Relearn baseline (button) | The board forgets both baselines and learns again (about a minute). Use it after moving the board |
| Bands scanned (select) | 2.4 and 5 GHz, 2.4 GHz only, 5 GHz only |
| Settings (numbers) | One per setting the board lists (learn time, rise thresholds, hold and clear times, ...), with its range and step. The board saves them to flash |
| Alarm beep (switch) | Only on boards with a buzzer, not the headless build |

**Polling**

- HA reads the detector every 10 s, the rate the board reports at. State changes in
  between aren't lost: jamwatch keeps the last 50, and the event entity fires each once,
  in order.
- If the token is rejected, or jamwatch has none, the entities become unavailable and a
  repair issue says how to fix it.

## Development

```bash
uv venv --python 3.14 && uv pip install -r requirements_test.txt
.venv/bin/python -m pytest
```

The tests use fixture JSON with fake keys and documentation-range IPs. They never contact a
real server. The design and the checked Kismet endpoint list are in
[docs/design.md](docs/design.md).

The logo source is [docs/logo.svg](docs/logo.svg). HA shows the PNGs in
`custom_components/kismet/brand/` as the integration's icon. Re-render them after an edit:

```bash
rsvg-convert -w 256 -h 256 docs/logo.svg -o custom_components/kismet/brand/icon.png
rsvg-convert -w 512 -h 512 docs/logo.svg -o custom_components/kismet/brand/icon@2x.png
```

## Roadmap

Not implemented: pausing and resuming datasources, device names and tags. See
docs/design-admin.md.

## License

MIT
