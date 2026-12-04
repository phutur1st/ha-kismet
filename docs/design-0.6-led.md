# 0.6.0 design: FlexHD LED rings (manual and threat level)

Status: design agreed, not built. The sensor side is in hom3lab-infra, branch
`feat/wids-flexhd-led` (`nodes/wids-sensors`, "FlexHD LED ring"). It isn't flashed yet.

## The endpoint (from the sensor branch)

`http://<sensor>:8099/cgi-bin/led`, plain HTTP on the LAN, with
`Authorization: Bearer <token>` on every request.

- **The token** is generated on each sensor: `uci get wids_led.main.token`, 48 hex
  digits.
- **Errors:**
  - 401 for a wrong or missing token;
  - 503 when the sensor has no token;
  - 400 for bad input;
  - bodies are capped at 256 bytes.
- **`GET`** returns `{"r","g","b","blink","capture":"ok|down|unknown"}`.
  - r/g/b/blink are **the colour HA last set**, even while the sensor overrides it with its
    own blue blink. So HA can compare what it wants with what's stored without being
    confused by that blink.
- **`POST`** with `{"r","g","b","blink"}` sets the colour and returns the same object.
  0/0/0 turns the ring off.
- **After a reboot** the colour is lost (it lives in `/tmp`), so the ring stays off until
  HA sets it again.
- **Capture faults:** when the sensor's capture processes have been down for 15 s, it
  blinks blue on its own and `capture` reads `down`.

| Sensor | Address | Where |
| --- | --- | --- |
| wids-flexhd1 | 10.0.0.242 | Server end (follower radio, full spectrum) |
| wids-flexhd2 | 10.0.0.244 | Bedroom (own channels) |

The U6 Lite has no LED.

## Setup in HA: one "LED ring" subentry per FlexHD

Each FlexHD is added under the existing Kismet entry:
**Settings → Kismet → Add LED ring**.

**Fields:**
- Name, e.g. "Bedroom FlexHD".
- Host, e.g. `10.0.0.244`; port 8099 by default.
- Token.

**When you submit:**
- The flow sends one `GET`, and fails with a clear message:
  - "token rejected" (401);
  - "no token on the sensor" (503);
  - "can't reach it".
- The subentry's unique ID is the host, so the same sensor can't be added twice.

**Token handling:**
- It's stored in the subentry data only.
- It's never logged, never in entity attributes, and redacted in diagnostics, along with
  the host's token field.
- A **Reconfigure** step can change the host or rotate the token.

Each LED ring is its own HA device (name, model "FlexHD LED ring", linked to the Kismet
server device). It has these entities:

| Entity | What it does |
| --- | --- |
| `light.<name>` | On/off, RGB colour, brightness. Brightness scales r/g/b on the HA side before sending |
| `select.<name>_mode` | `off` / `manual` / `threat` |
| `binary_sensor.<name>_capture` | Problem class: **on** when the sensor reports `capture: down` (it's blinking blue); unknown for `unknown`. Diagnostic category |

The capture sensor is useful alongside the existing Kismet "… running" sensors. Those
show what Kismet receives, while this one shows the sensor's own processes, so a fault on
one side can be told apart from the other.

## Modes

**`off`**
- HA keeps the ring at 0/0/0. Nothing turns it back on except you: changing the mode, or
  turning the light on.

**`manual`**
- The ring shows the light entity's colour and brightness.

**`threat`**
- The ring shows the worst open incident's level, using the colour map below.
- The light entity's state mirrors what's shown: on, with the threat colour.

**How the light and the select work together**, so a schedule can't be overridden:

| Action | Result |
| --- | --- |
| `light.turn_off` | Mode becomes **`off`** (an explicit off wins, whatever the mode was) |
| `light.turn_on` with a colour or brightness | Mode becomes **`manual`** with that colour |
| `light.turn_on` with nothing else | Goes back to the mode it was in before it was turned off (`threat` or `manual`), so "off at night, on in the morning" restores threat mode |
| Selecting `threat` | Follows incidents from then on |

- **Threat mode never acts while the mode is `off`.** An incident at night doesn't light
  up the bedroom. (Option below for critical.)
- **The mode and the manual colour survive HA restarts** (restore state). The ring itself
  is re-sent after a restart.

**Bedroom night schedule** is then two plain actions in an automation or a schedule:
`select.select_option` → `off` at night, and → `threat` in the morning. Or
`light.turn_off` / `light.turn_on`.

## Threat level

- **What counts:** the worst severity among **open incidents** (`AlertHub.open_incidents()`).
  - An incident closes after its quiet period, so the ring goes back to "none" on its own.
  - Neighbor alerts don't open incidents, so they never light the ring.
  - `RFJAMMING` (high) does.
- **Which incidents count:** by default, the same rule as the push automation: high or
  critical anywhere, or medium involving your network. So the ring matches your phone.
  Low incidents and neighbors' medium ones don't change the colour. The options are "push
  rule" (default), "all incidents" or "my network only".
- **Timing:** the ring updates the moment an incident opens, escalates or closes (incident
  listener), not on a poll.

**Default colour map** (options flow, per LED ring, with HA's colour picker; each row also
has a blink option):

| Level | Colour | RGB | Blink |
| --- | --- | --- | --- |
| No open incident | dim green | 0, 40, 0 | no |
| medium (on your network) | amber | 255, 150, 0 | no |
| high | orange | 255, 60, 0 | no |
| critical | red | 255, 0, 0 | yes |

- **"No incident" can be set to off** (0/0/0), if a steady green is too much.
- **Threat brightness:** a separate setting (default 100%) scales the whole map. It's
  separate from manual brightness, so a dim manual colour doesn't hide an alert.
- **Critical overrides off:** an option, default **no**, so off always wins as asked. Turn
  it on for flexhd1 at the server end if you'd want a critical incident shown there even
  when it's off. Each LED ring has its own setting.

## Keeping the ring in sync

A small coordinator per LED ring:

- **Polls every 30 s:** a `GET` updates the capture sensor and availability (unreachable,
  401 or 503 make the entities unavailable, with a repair issue for 401/503).
- **Re-sends when it differs:** if the stored colour differs from what HA wants, HA `POST`s
  it again. This covers a sensor reboot, which loses the colour from `/tmp`, within 30 s.
- **Sends immediately** on any mode, light or incident change.
- **Retries quietly:** a failed `POST` is retried on the next poll and logged once
  per outage, without the token.

## Not in scope

- U6 Lite (no LED).
- Changing the sensor's own blue fault blink. Set `wids_led.main.status_indicator=0` on
  the sensor if you want it off.
- HTTPS. The endpoint is plain HTTP on the LAN, like capture and port 2501, so the token
  crosses the LAN unencrypted. A stolen token can only change the ring colour.

## Tests

All against a fake LED endpoint, with fake tokens:

- **Config flow:** success; 401, 503 and unreachable; duplicate host; reconfigure.
- **Light:** brightness scaling; turn off sets mode `off`; a bare `turn_on` restores the
  last mode.
- **Threat mode:**
  - colour for each level, and the blink for critical;
  - the push-rule filter (a neighbor's medium incident leaves it green), and the
    "all" / "my network only" options;
  - nothing happens while `off`, unless "critical overrides off" is on.
- **Sync:** a stored-colour mismatch after a "reboot" (GET returns 0/0/0) is re-sent;
  `capture: down` turns the problem sensor on.
- **Secrets:** diagnostics redact the token; no log line contains it.
- **Restore:** mode and manual colour survive a restart.

## Decided (Dec 4, 2026)

1. **No incident:** dim green (0/40/0). It can still be set to off per ring.
2. **Critical overrides off:** no, on both rings. Off always wins, and critical incidents
   still push to the phone.
3. **Threat counts:** the push rule (high or critical anywhere, medium on your network).
