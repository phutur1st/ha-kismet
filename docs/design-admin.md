# Exploration: admin-key functions (phase 2)

Status: built in 0.3.0 (the "HA holds the admin key" plan below). The capture ring was enabled on hlos by compose#26.

Checked against the Kismet source at tag 2026-10-R1 (`361328d9`).

## The catch: admin is all or nothing

Kismet has two roles that matter here:

- **readonly** (`RO_ROLE`): what ha-kismet uses today.
- **admin** (`LOGON_ROLE`): every write endpoint needs it.

There is no narrower role for "control datasources only". `kis_net_beast_httpd.h:736`: a route with a role matches the admin login or that one role. The datasource routes name only `LOGON_ROLE`.

So a key that can lock a channel can also do everything else admin can, including:

- **`/auth/apikey/generate`, `/auth/apikey/revoke`, `/auth/apikey/list`:** mint new keys, including admin keys, or lock you out.
- **`/datasource/add_source`:** open new capture sources.
- **`/logging/by-uuid/:uuid/stop`:** stop the kismetdb log, which is your evidence.
- **`/alerts/definitions/define_alert`, `/alerts/raise_alerts`:** define alerts or inject fake ones.

Anyone who gets the key from HA's storage, a backup or a compromised add-on gets all of that. Any phase 2 design has to treat this as the main risk.

## What an admin key could do for this setup

Ranked by how much it helps the WIDS:

| # | Feature | Endpoint | Value | Risk |
|---|---|---|---|---|
| 1 | **Follow an incident:** lock a hopping radio on the incident's channel for N minutes, then resume hopping | `set_channel.cmd` `{"channel":"40"}`, `set_hop.cmd` | High. fhd hops 39 channels, so it sees a short burst for about 1/39 of the time. Locking it on the attack channel captures the whole thing in the pcap. | Low if time-limited. While locked, that radio misses other channels. |
| 2 | **Watch a MAC:** raise DEVICEFOUND/DEVICELOST when a transmitter from an incident comes back | `/devices/alerts/mac/both/add.cmd` `{"mac": ...}`, `.../remove.cmd` | Medium. It tells you the attacker is back, and the alerts arrive through the eventbus integration you already have. | Low. Runtime only: the list resets when Kismet restarts unless it's also in config. |
| 3 | **Pause / resume a source** | `pause_source.cmd`, `resume_source.cmd` | Low to medium. Silence a sensor during your own tests or AP maintenance. | Medium. A paused sensor is a blind spot, and today's Repairs issue would fire for it. |
| 4 | **Name or tag a device** | `/devices/by-key/:key/set_name.cmd`, `set_tag.cmd` | Low. Labels your own gear in Kismet's UI. | Low. |
| 5 | **Mark a point of interest** | `/poi/create_poi.cmd` | Low. Bookmarks an incident in the kismetdb. | Low. |

Never exposed: anything under `/auth/apikey/*`, `add_source`, `update_definition`, `close_source`, `disable_source`, `/logging/*`, `/alerts/definitions/define_alert`, `/alerts/raise_alerts`, `/gps/*`, `/phy/ADSB/proxy/create`.

## How it would look in HA (if built)

All of this would only exist when a separate admin key is set in the options. It would be kept apart from the readonly key so either can be revoked on its own, and redacted from diagnostics.

1. **`kismet.lock_channel`** action. Inputs: datasource (or host), channel, `duration` (default 10 min, max 60).
   - It records the source's current hop state and locks the channel. A timer restores hopping when the duration ends, and so does unloading or reloading the integration.
   - **`kismet.resume_hop`** ends it early.
   - An optional option, **Follow incidents**, does this automatically. When an incident at high or above opens, or one marked `own_network` escalates, it locks a chosen hopper (for example fhd-5 for 5 GHz channels, fhd-24 for 2.4 GHz) on the incident's channel for the incident gap. Default off.
2. **`kismet.watch_mac`** / **`kismet.unwatch_mac`** actions, with `found`, `lost` or `both`. This could be added to the push notification as an action button: "Watch this transmitter".
3. A **switch** per datasource for running/paused, while it's paused the Repairs check skips that source.
4. Device naming, tags and POIs: leave out unless you want them.

Each call would be logged in HA's logbook: who called it (user or automation), what, which source, and until when.

## Decision (2026-12-02): HA holds the admin key

You chose to keep it simple: HA calls Kismet directly with a second key that has the admin role. No sidecar or proxy.

What that accepts:

- Anyone who gets the key out of HA's `.storage`, a backup or a compromised add-on has full Kismet admin from anywhere on the LAN, because port 2501 is published on `10.0.0.137`.

What the integration does to limit the damage:

- **Separate key.** It's a separate option field, named `ha-control` in Kismet. Revoking it never touches the readonly key or the forwarder's key, and it's redacted from diagnostics.
- **Fixed endpoint list.** The client has one method per allowed endpoint and no generic "POST anything":
  - `set_channel`
  - `set_hop`
  - `/devices/alerts/mac/*/add|remove`
  - `/logging/pcapng_ring/snapshot/<label>`
- **Time limits.** Every lock expires by itself, and hopping is restored on unload and at startup.
- **Readonly stays readonly.** The readonly key keeps doing all reads and the eventbus. The admin key is used only for those calls.

Optional, outside the integration:

- A host firewall rule (DOCKER-USER chain) on hlos so only HA, the three sensors and your workstation can reach 2501. That shrinks who could use a stolen key.

## Packet capture: the pcapng ring

Your Kismet build has a ring-buffer packet log (`kis_pcapng_ring_logfile.cc`).

- **Setup on hlos:** it's configured in the image (8 × 8 MB ring, persisted snapshots pruned after 14 days or 2 GB, 256 MB free-space floor), but not enabled. `log_types=kismet` only, and kismetdb packet logging is off (`kis_log_packets=false`).
- **What a snapshot saves:** `POST /logging/pcapng_ring/snapshot/<label>.cmd {"post_seconds": N}` (admin) writes two files:
  - `pre.pcapng`: what the ring holds, roughly the last few minutes at today's packet rate
  - `post.pcapng`: the next N seconds, at most 60
  - Both go to `<persist_dir>/<label>/`.
- **Response timing:** the request returns only after the post window, so the client timeout must exceed `post_seconds`.

## 0.3.0 plan

### compose (hlos, a PR for you to merge and deploy)

In `hlos/kismet/kismet_site.conf`:

- `log_types=kismet,pcapng_ring`
- `pcapng_ring_persist_dir=/data/captures`. The image default `/var/lib/kismet/captures` is inside the container and would be lost on redeploy. `/data` is the `/stack/kismet/data` volume, with 662 GB free.

In `hlos/kismet/docker-compose.yml`:

- A `tmpfs` mount for `/run/kismet/ring` (`size=96m`), so the always-rotating ring stays in RAM instead of writing to the container layer.

Then:

- Restart Kismet. I check that the log is open: a snapshot with a test label returns paths, and files appear under `/stack/kismet/data/captures`.
- README: create the `ha-control` admin key in the Kismet UI and add it in the integration options.

### ha-kismet 0.3.0

- **Options:** *Admin key*, optional, separate from the readonly key. The form checks it with `/session/check_login`, which must report admin. Without it, nothing below exists.
- **Actions:**
  - `kismet.lock_channel`: datasource, channel, `duration` (default 10 min, max 60). Remembers the hop state, locks the channel, and restores hopping when the time is up.
  - `kismet.resume_hop`: datasource. Ends a lock early.
  - `kismet.capture`: label (optional; default from the incident id or the time), `post_seconds` (default 30, max 60), and optionally datasource + channel to lock for the capture.
    - Returns the snapshot paths as an action response.
    - Fires `kismet_capture` (`label`, `pre_path`, `post_path`, `reason`).
  - `kismet.watch_mac` / `kismet.unwatch_mac`: mac, with found/lost/both. Runtime only.
- **Buttons:**
  - **Lock and capture** on the server device: takes the newest open incident, locks the matching follower radio on its channel and takes a snapshot. With no open incident it just takes a snapshot.
  - **Resume hopping** per follower radio.
- **Follow incidents** (option, off by default): when an incident at high or above opens, or one marked `own_network` escalates, lock the follower radio for its band on the incident's channel for the incident gap and take a snapshot labelled with the incident id. Defaults: `fhd-24` for 2.4 GHz, `fhd-5` for 5 GHz. At most one lock per radio; a newer incident replaces an older one.
- **Entities:**
  - Per follower radio, a `binary_sensor` "… channel locked" (attributes `channel`, `until`, `reason`).
  - A `sensor` "Last capture" (timestamp, with `label`, `pre_path` and `post_path`).
- **Incident events:** gain `capture_label` when a capture was taken for the incident.
- **Restoring hopping:** on expiry, unload and reload. At startup, any radio the integration locked in an earlier run, as recorded in its own storage, is returned to hopping.
- **Push automation:**
  - Incident pushes can carry action buttons: "Lock and capture" (calls `kismet.capture` with the incident's channel) and "Watch transmitter".
  - Captures that are taken get a short follow-up notice with the label.
- **Dashboard:** a "Response" section with the two buttons, the lock sensors and the last capture.
- **Tests:** fake admin endpoints in the fixtures. They cover:
  - lock and expiry
  - restore on unload and at startup
  - follow-incidents band selection
  - a capture timeout longer than `post_seconds`
  - nothing created without the admin key
  - the key absent from URLs and diagnostics

### Order

1. compose PR: enable the ring and a persistent capture dir. You merge and deploy, then I check a snapshot on hlos. That snapshot needs an admin key, so you'd create `ha-control` first, or run the check yourself in Kismet's UI.
2. ha-kismet 0.3.0.
3. A supervised test: a test burst while we watch fhd-5 lock, a capture land in `/stack/kismet/data/captures/<label>/`, and hopping resume.

## Left out of 0.3.0

Pause/resume switches, device names and tags, POIs, and anything key-related.
