# ha-kismet design (v1, read-only)

A Home Assistant custom integration (`custom_components/kismet`, domain `kismet`) for a
Kismet WIDS server. Distributed through HACS as a custom repository.

Pinned server: **kismet-2026-10-R1** (tag commit `361328d9702457e7ba27b2be796a196180e765e8`).
Every endpoint path and JSON field below was checked against that source tree; the file
references are given so the next version bump can be re-checked quickly.

## 1. Kismet API surface used

### Auth

- `kis_net_beast_httpd.cc:47`: the auth cookie name is `KISMET`. The server reads it from
  the `Cookie` header, or from a `?KISMET=` URI variable only when **no** `Cookie` header is
  present (`:1328-1341`). The integration always sends `Cookie: KISMET=<key>` and never puts
  the key in a URL, so it cannot leak into proxy or HA logs.
- Roles (`:43-45`): `admin` (LOGON_ROLE), `readonly` (RO_ROLE), `any`. An `admin` token passes
  every role check (`kis_net_beast_route::match_role`).
- A bad or missing key gets HTTP **401** (`:1424`, `:1472`), for websockets too.
- `GET /session/check_session` (role `any`) answers 200 "Session valid".
- `GET /session/check_login` (role `admin`) answers 200 only for an admin key.

### Endpoints (all GET, role `readonly` unless noted)

| Path | Source | Used for |
|---|---|---|
| `/system/status.json` | `system_monitor.cc:110` | validation + server sensors (poll) |
| `/datasource/all_sources.json` | `datasourcetracker.cc:655` | per-source entities (poll) |
| `/alerts/definitions.json` | `alertracker.cc:97` | event entity `event_types` (once at setup) |
| `/alerts/last-time/<ts>/alerts.json` | `alertracker.cc:126` | backfill alerts missed while the websocket was down |
| `/devices/by-mac/<mac>/devices.json` (POST `{"fields": [...]}`) | `devicetracker.cc:367` (RO) | channel/frequency for alerts Kismet sends with channel 0; `seenby` per-source signal for rough location |
| `/session/check_login` (admin) | `kis_net_beast_httpd.cc:268` | config flow: refuse admin keys for v1 |
| `/eventbus/events.ws` (websocket) | `eventbus.cc:60` | live alerts |

### Eventbus protocol (`eventbus.cc:60-125`)

- Text frames only (a binary frame closes the socket).
- Client sends `{"SUBSCRIBE": "ALERT"}`. An optional `"fields": [...]` key is passed to
  `serialize_with_json_summary` to trim the payload.
- Each event is the serialized event-content map. The alert tracker inserts the alert under
  the key `"ALERT"` (`alertracker.cc:395-397`, `alert_event()` returns `"ALERT"`,
  `alertracker.h:529`), so each frame is `{"ALERT": {"kismet.alert.header": ..., ...}}`.
- No server-side keepalive is promised, so the client uses aiohttp `heartbeat=30` pings.

### Field names

**System** (`system_monitor.cc:256-285`): `kismet.system.devices.count`,
`kismet.system.timestamp.sec`, `kismet.system.timestamp.start_sec`, `kismet.system.version`,
`kismet.system.git`, `kismet.system.server_name`, `kismet.system.server_description`,
`kismet.system.memory.rss`.

**Datasource** (`kis_datasource.cc:3857-3968`): `kismet.datasource.uuid`, `.name`,
`.running`, `.paused`, `.error`, `.error_reason`, `.warning`, `.remote`, `.remote_ip`,
`.hardware`, `.interface`, `.capture_interface`, `.channel`, `.channels`, `.hopping`,
`.hop_rate`, `.hop_channels`, `.num_packets`, `.num_error_packets`, `.retry_attempts`,
`.total_retry_attempts`, and `.packets_rrd` (a dynamic field, `:3930`, absent until the
first packet).

- `remote_ip` is not a bare IP. For websocket remote sources it is `"WS 192.0.2.x"`
  (`kis_external.cc:343-348`), for TCP sources a bare address, and for local IPC sources
  `"PID 1234"`. The integration extracts an IP with `ipaddress` and treats anything else as
  local.
- RRD (`trackedrrd.h:391-413`): `kismet.common.rrd.minute_vec` holds 60 per-second samples.
  `pre_serialize()` adds a blank sample at "now", so stale seconds read as 0 and
  **packets/min = sum(minute_vec)**. If the RRD is absent, fall back to the
  `num_packets` delta between polls.

**Alert** (`alertracker.h:245-290`): `kismet.alert.header`, `.class`, `.severity`, `.hash`,
`.timestamp` (float sec.usec), `.transmitter_mac`, `.source_mac`, `.dest_mac`, `.other_mac`,
`.channel`, `.frequency` (kHz), `.text`, `.phy_id`, `.device_key`.

**Severity enum** (`alertracker.h:50-56`): 0 info, 5 low, 10 medium, 15 high, 20 critical.

Alert headers that exist in this tag (for the "active" groups): `APSPOOF`, `DEAUTHFLOOD`,
`BCASTDISCON`, `CHANCHANGE`, `DOT11CSASPOOF`, `DISCONCODEINVALID`, `DEAUTHCODEINVALID`,
`SOURCEERROR`, among about 60 others.

## 2. Architecture

```
config entry ──► KismetClient (aiohttp, HA shared session, Cookie header per request)
     │
     ├─► KismetCoordinator (DataUpdateCoordinator, 30 s by default)
     │      GET status + all_sources in parallel → KismetData
     │      401 → ConfigEntryAuthFailed (starts reauth); other errors → UpdateFailed
     │      runs the expected-source check → Repairs issues
     │
     └─► KismetEventStream (entry background task)
            ws_connect /eventbus/events.ws → SUBSCRIBE ALERT
            each frame → KismetAlert → AlertHub.dispatch()
            reconnect: exponential backoff 1 s → 60 s with jitter; reset after 60 s connected
            on reconnect: backfill /alerts/last-time/<last_ts>/alerts.json, dedup by hash
            401 on handshake → entry.async_start_reauth, stop retrying
            unload: cancel task, close ws (no orphan tasks)

AlertHub: fires bus event `kismet_alert`, feeds the event entity, the active sensors and
the alert-rate counter (dispatcher signal per entry).
```

There is a single `KismetRuntimeData` in `entry.runtime_data` (client, coordinator, stream,
hub).

### Sensor-host grouping (no hardcoding)

1. Host key = the IP parsed from `remote_ip` for remote sources.
2. Device name = the longest common name prefix of the host's sources, with trailing `-_.`
   trimmed (`u6l-24` + `u6l-5` → `u6l`; `fhd2-24` + `fhd2-5` → `fhd2`). A single-source host
   uses the name up to its last separator. Falls back to the IP.
3. Local (non-remote) sources attach to the Kismet server device.
4. A source that is down may lose its `remote_ip` (`"WS: n/a"`). The coordinator remembers
   `uuid → host key` from earlier polls so the source doesn't jump devices. On a cold start
   with a source already down, it is matched to an existing group by name prefix.
5. Device identifier: `(kismet, "<entry_id>:host:<ip>")`, with the model taken from
   `kismet.datasource.hardware`.

## 3. Entities

All entities have `has_entity_name`, translation keys and a stable `unique_id`
(`<entry_id>:<source uuid>:<key>` or `<entry_id>:server:<key>`).

### Server device ("Kismet <server_name>", sw_version = `kismet.system.version`)

| Entity | Kind | Source |
|---|---|---|
| Devices | sensor, measurement | `kismet.system.devices.count` |
| Alert rate | sensor, alerts/h, measurement | alerts seen in the last 60 min (eventbus) |
| Started | sensor, device_class timestamp | `timestamp.start_sec` (HA's preferred form of "uptime") |
| Eventbus | binary_sensor connectivity, diagnostic | websocket connected |
| Memory | sensor kB, diagnostic, disabled by default | `kismet.system.memory.rss` |
| Last alert | event entity | see §4 |
| Evil twin active | binary_sensor problem | `APSPOOF`, `DOT11CSASPOOF` |
| Deauth attack active | binary_sensor problem | `DEAUTHFLOOD`, `BCASTDISCON`, `DEAUTHCODEINVALID`, `DISCONCODEINVALID` |
| Channel change active | binary_sensor problem | `CHANCHANGE` |
| Any alert active | binary_sensor problem | any alert with severity ≥ the option (default medium) |

### Per datasource (on its sensor-host device)

| Entity | Kind | Source |
|---|---|---|
| `<name>` running | binary_sensor connectivity | `running && !error && !paused` |
| `<name>` packets | sensor packets/min, measurement | sum of the RRD `minute_vec` |
| `<name>` channel | sensor | `channel`, or `hopping` when hopping (attributes: hop_rate, hop channel count) |
| `<name>` last error | sensor, diagnostic | `error_reason` (truncated to 255), `none` when clear |

Sources that appear after setup are added dynamically (a coordinator listener compares known
uuids). Sources that disappear go unavailable and are not deleted.

## 4. Alerts

Every alert, live or backfilled, produces:

- **Bus event `kismet_alert`** with: `entry_id`, `header`, `class`, `severity` (text),
  `severity_level` (int), `text`, `transmitter_mac`, `source_mac`, `dest_mac`, `other_mac`,
  `channel`, `frequency_mhz`, `timestamp` (ISO-8601 UTC), `hash`, `backfilled` (bool).
  The `00:00:00:00:00:00` MAC placeholders become `null`.
- **Event entity** `event.kismet_last_alert`. `event_type` is the lowercased header, and
  `event_types` comes from `/alerts/definitions.json` at setup, plus `other` for headers
  defined later. The attributes are the same payload.
- **Active binary_sensors**: each matching alert extends `active_until = now + window`
  (option, default 300 s) and schedules a clear with `async_call_later`. Attributes: `count`
  in the window, `last_header`, `last_transmitter`, `last_text`. They are not restored
  from HA's state store. At start-up they are rebuilt from Kismet's own alert history
  (below), so one stays on only if a matching alert is still inside its window.

Backfill events are rate-limited to the last 15 minutes, so a long outage doesn't replay
hours of alerts into automations.

**Missing alert channels.** Every 802.11 alert passes `dot11info->channel`, which comes only
from the DS Parameter Set IE (`phy_80211_dissectors.cc:2162`, default `"0"` at
`phy_80211.cc:174`). 5 GHz beacons usually omit that IE, so their alerts carry channel 0;
CHANCHANGE even computes the HT primary channel (`phy_80211.cc:3948`) but raises the alert
with the empty one (`:4415`). `kismet.alert.frequency` is registered but never set. When an
alert has no channel, the stream looks up the transmitter (or source) MAC via by-mac, takes
the most recently seen IEEE802.11 device with a non-zero channel, and marks the alert
`channel_from_device`. Results are cached per MAC for 60 s; failures leave the alert as is.

At start-up (first connect after setup, restart or reload) the stream loads the last hour
from `/alerts/last-time/<now-3600>/alerts.json` *before* subscribing. These alerts fill the
alert rate, the active windows and the dedup set, but fire no events, so a reload neither
resets **Alert rate** to 0 nor replays alerts into automations. Loading before subscribing
means a live alert can't be swallowed as a duplicate of the history.

**0.2: neighbor filter, incidents, location.** See [design-0.2.md](design-0.2.md).

## 5. Flows

- **User step**: `url` (default `http://<host>:2501`), `api_key`, `verify_ssl`.
  Validation:
  1. `GET /system/status.json`: 401 → `invalid_auth`, connection error → `cannot_connect`,
     non-JSON → `not_kismet`.
  2. `GET /session/check_login`: 200 → `admin_key` (v1 asks for a `readonly` key; admin
     comes in phase 2 as a separate optional key).

  The unique id is the normalized URL (scheme://host:port).
- **Reauth**: asks only for the new key and re-validates against the stored URL.
- **Reconfigure**: change the URL or key without deleting the entry.
- **Options**: scan interval (10–300 s, default 30), active window (30–3600 s, default 300),
  minimum severity for "any alert" (default medium), expected sources (multi-select of the
  source names currently known), and source-down grace (default 120 s).

## 6. Repairs

For each name in *expected sources*: if the source is missing from `all_sources`, or not
running, for longer than the grace period, create the issue `source_down_<name>` (severity
warning, not fixable, with the error reason as a placeholder). Delete it as soon as the
source is running again. Removing a name from the option deletes its issue.

## 7. Diagnostics

Config-entry diagnostics: entry data and options with `api_key` redacted, the last status
(trimmed: version, git, server name, device count, start time), the sources (the full
datasource dicts minus RRD vectors), eventbus state (connected, reconnect count, last error,
last alert time), and the alert counters.

## 8. Packaging

- `manifest.json`: `iot_class: local_push`, `integration_type: hub`, `config_flow: true`,
  no extra requirements (aiohttp ships with HA), `version` semver.
- `hacs.json`: `name`, `homeassistant` minimum version, `render_readme`.
- CI: hassfest + HACS action + pytest (`pytest-homeassistant-custom-component`).
- Tests use fixture JSON captured from the source field names with **fake keys**
  (`test-readonly-key`). They never touch the real server.

## 9. Phase 2 (notes only, no code in v1)

An optional second key with the Kismet `admin` role (the source calls it LOGON_ROLE,
string `"admin"`), entered in the options flow and kept separate from the readonly key so it
can be revoked independently. Verified endpoints (all `datasourcetracker.cc`, role
`admin`, `.cmd` / `.jcmd` extension, POST with an `application/json` body or a form field
`json=`):

| Action | Endpoint | Line | Notes |
|---|---|---|---|
| Pause source | `POST /datasource/by-uuid/<uuid>/pause_source.cmd` | 1067 | errors if already paused |
| Resume source | `POST /datasource/by-uuid/<uuid>/resume_source.cmd` | 1089 | errors if already running |
| Lock channel | `POST /datasource/by-uuid/<uuid>/set_channel.cmd` `{"channel":"6"}` | 738 | same endpoint with `channels` (list), `rate` and `shuffle` sets a hop pattern |
| Resume hopping | `POST /datasource/by-uuid/<uuid>/set_hop.cmd` | 832 | re-enables hop on the existing channel list |
| Close/open source | `.../close_source.cmd`, `.../open_source.cmd` | 877, 913 | probably not exposed |

The HA surface would be a `switch` per source for paused/running, a `select` per source for
the channel (`hop` plus each channel in `kismet.datasource.channels`), and services
`kismet.lock_channel` / `kismet.resume_hop`. All of them are only created when the admin key
is configured.

## 10. Decisions (reviewed 2026-12-01)

1. Licence: MIT.
2. An admin-role key is rejected in the config flow (`admin_key` error). Admin access comes
   only through the phase-2 optional key.
3. Backfill window: 15 minutes.
4. Default minimum severity for "Any alert active": medium.
