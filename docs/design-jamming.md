# Design: RF jamming detection with a HackRF

Status: built. rf-jamwatch is in the compose kismet stack (hlos/kismet/jamwatch); ha-kismet 0.5.0 adds the Jamming active sensor.

## Why

Kismet only sees frames it can decode. A jammer floods the channel with noise, so there
are no frames to decode. Today that looks like sensors going quiet, with no alert. Deauth
attacks are already covered (DEAUTHFLOOD, BCASTDISCON, and the invalid-code alerts since
compose #32). RF jamming is the remaining gap.

A HackRF can sweep both Wi-Fi bands about ten times a second and measure the noise level
directly.

## What exists

- **Kismet.** Its HackRF sweep helper is switched off in the 2026-10-R1 build, and no server
  code reads sweep data. So the HackRF can't go *into* Kismet.
- **Kismet's alert API.** It accepts alerts from outside:
  - `POST /alerts/definitions/define_alert.cmd`: name, description, class, severity,
    throttle and burst.
  - `POST /alerts/raise_alerts.cmd`: name, text, channel, and optional MACs.
  - Both need an admin key. Definitions aren't saved, so they're gone after a Kismet restart.
- **HackRF on hlos.** It isn't plugged in now. hlos's ports are USB 2.0, which is what the
  HackRF uses. `trunk-recorder` mounts all of `/dev/bus/usb`, so a new SDR must be picked
  by serial number to avoid a clash.

## Proposal

### 1. A new `rf-jamwatch` container (compose PR to phutur1st/compose)

**Image**

- Debian slim with the `hackrf` package (`hackrf_sweep`) and a small Python script. The
  standard library is enough: at 1 MHz bins that's about 850 bins × 10 sweeps a second.

**Sweep**

```
hackrf_sweep -d <serial> -f 2400:2500 -f 5150:5900 -w 1000000 -l 16 -g 20
```

- The amplifier stays off. The gains are a starting point, to be tuned so your own APs
  don't overload the HackRF.
- Receive only. The container never transmits.

**Measuring each Wi-Fi channel** (2.4 GHz ch 1–13; 5 GHz ch 36–165, at 20 MHz)

- Over a rolling 5 s window, the script tracks two numbers:
  - **floor**: the 10th-percentile power across the channel's bins.
  - **occupancy**: the share of samples more than 6 dB above the normal floor.
- Why the 10th percentile:
  - Wi-Fi traffic and microwave ovens come in bursts (an oven is on about half of each
    mains cycle), so the floor between bursts stays low.
  - A jammer is on all the time, so the floor rises.
- **Baseline**: each channel's normal floor. It's a slow average (about an hour), only
  updated while nothing is alerting, and saved to disk so a restart keeps it. There are
  no alerts for the first 10 minutes after a cold start.

**Detection**

- **Suspected:** the floor is ≥ 10 dB above baseline, or occupancy is ≥ 95%, for ≥ 10 s.
- **Ends:** after 30 s back below (threshold − 3 dB), so it doesn't flap.
- **Cross-check with Kismet** (read with the same key, every few seconds): did the frames
  Kismet decodes on those channels drop?
  - Noise up and frames down: jamming.
  - Noise up and frames normal or up: probably heavy legitimate traffic. It's reported at
    low severity, or not at all.

**Severity**

| Case | Severity |
| --- | --- |
| Noise up and frames down, on a channel your network uses | critical |
| A whole band, or 3+ channels (barrage jammer) | high |
| One channel, with no frame drop | medium |

Your own channels come from the APSPOOF BSSIDs that Kismet sees, or from a setting.

**Reporting through Kismet**

- At startup, and again whenever Kismet restarts, it defines `RFJAMMING`:
  class `DENIAL`, throttle 5/min, burst 1/sec.
- It raises the alert when jamming starts and every 60 s while it lasts. Example text:

  > RF jamming suspected on 2.4 GHz ch 1–11 (2401–2483 MHz): floor +18 dB above normal for
  > 25 s; Kismet frames on those channels down 91%. Sensor: HackRF, Server Room.

- It needs its own admin key, set in Komodo. I'll never ask to see it.

**Status page**

- A small JSON endpoint inside the stack, with per-channel floor, occupancy, baseline and
  sweep rate.
- It isn't published until you want HA sensors for it (phase 2).

**USB access**

- `devices: [/dev/bus/usb]` plus `device_cgroup_rules: ["c 189:* rmw"]`, not `privileged`.
- `hackrf_sweep -d <serial>` pins it to the HackRF.

### 2. ha-kismet changes (small, next release)

- A new active group **`jamming`** (`RFJAMMING`), giving a "Jamming active" binary sensor.
  `any_alert`, incidents, the push automation and "What happened" already work for any
  alert type.
- Re-read `/alerts/definitions` after a reconnect, so `rfjamming` becomes its own event
  type rather than `other` once the container has defined it.
- Jamming alerts have no MAC, so incidents group them by header. A long jamming spell
  becomes one incident.
- Nearest zone: Kismet's alert has no MAC to locate from, so the text names the sensor's
  location instead.

### 3. Phase 2 (later, optional)

- Per-band noise floor and occupancy sensors in HA, read from the status page.
- A cheaper second opinion with no new hardware: the OpenWrt sensors can report
  `iw survey dump` noise and channel-busy time. That only covers the channel each radio
  is on, and noise reporting varies by driver.

## Limits

- **One location.** The HackRF hears jamming near it. A weak jammer by a far AP can still
  hide, though the Kismet frame drop would show up.
- **Reactive jammers.** These only transmit while a real frame is on the air, so they barely
  move the floor. The frame-drop and deauth alerts are the better signal for those.
- **Other interference looks like jamming.** Video senders, some baby monitors and faulty
  devices are on all the time too. They're real interference worth knowing about, and the
  alert text says "suspected".
- **DFS.** On 5 GHz DFS channels, radar pulses are short and the 10th-percentile floor
  ignores them.

## Testing

- **Never transmit a test jammer.** Jamming is illegal (FCC §333), including with the
  HackRF itself.
- **Unit tests** replay recorded `hackrf_sweep` CSV: a quiet baseline, busy traffic, a
  microwave oven, and synthetic constant noise added to a recording.
- **Live checks:**
  - Run a microwave oven near the HackRF: it should *not* alert.
  - A large download: occupancy rises, with no alert and no frame drop.
  - A `--test-alert` flag raises one `RFJAMMING` alert marked TEST, to check the HA path end
    to end.

## Decisions for you

1. **Placement.** Put the HackRF on hlos (Server Room, next to the U6 Lite), or on another
   box closer to the middle of the house? Placement decides which jamming it hears.
2. **Antenna.** The HackRF's stock telescopic antenna is poor at 5 GHz. A dual-band
   2.4/5 GHz antenna is better.
3. **Key.** It needs an admin key for the container, which you'd create in Kismet and set in
   Komodo.
