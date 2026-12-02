# ha-kismet 0.2 design: neighbor filter, incidents, rough location

Status: built in 0.2.0. One change from the draft: neighbor alerts don't update the Alert event entity either, so its logbook isn't flooded.

## 1. Neighbor filter

Most alerts on Dec 1–2 came from neighbors' networks:

| Alert type | Count | Severity |
|---|---|---|
| CHANCHANGE | 210 | low |
| BEACONRATE | 55 | high |
| PROBECHAN | 24 | medium |
| BCMWPSMONITOR | 4 | – |

All 55 BEACONRATE alerts came from 50:6F:9A:01:xx:xx (Wi-Fi Aware). BEACONRATE is rated high, so today these get pushed to the phone.

Two new options:

| Option | Default | Meaning |
|---|---|---|
| Own BSSIDs | empty | Your APs' MACs (the 4 BSSIDs listed in compose#25) |
| Own-only alert types | CHANCHANGE, BEACONRATE, PROBECHAN, BCMWPSMONITOR | These types only matter when they involve one of your BSSIDs |

Each alert gets two new fields:

- `own_network`: true if any of transmitter, source, dest or other MAC is one of your BSSIDs.
- `neighbor`: true if the alert type is in the own-only list and `own_network` is false.

What happens to neighbor alerts:

- They still fire `kismet_alert` with `neighbor: true`, so a dashboard can count them.
- They don't turn on any "… active" sensor or **Any alert active**.
- They don't open incidents.
- They aren't counted in **Alert rate**. A new attribute, `neighbor_rate`, counts them separately.

The filter is empty until you set the own BSSIDs. Until then, nothing changes.

The rule matches compose#25's `OWN_ONLY_ALERTS`, so Discord and HA follow the same rule.

## 2. Incidents

An incident groups alerts from one transmitter (or the source MAC, if Kismet gave no transmitter). It stays open while alerts keep arriving and closes after **incident gap** seconds with none. The gap is an option, default 300 s.

Example: one tool sends deauths, a CSA spoof and a CHANCHANGE from the AP's BSSID. That becomes one incident, not three pushes.

Incident record:

| Field | Meaning |
|---|---|
| `id` | Short id, stable for the incident's life |
| `transmitter` | Grouping MAC |
| `types` | Alert headers seen, in first-seen order |
| `count` | Number of alerts |
| `first`, `last` | Times of the first and latest alert |
| `severity` | Highest severity so far (plus `severity_level`) |
| `targets` | Dest/other MACs, broadcast excluded, capped at 10 |
| `channels` | Channels seen |
| `own_network` | true if any of its alerts involved one of your BSSIDs |
| `location`, `signals` | Location fields, see §3 |

Bus event `kismet_incident`, with a `phase` field:

- `opened`: on the first alert.
- `escalated`: when the highest severity rises, or (0.2.2) when the incident first involves one of your BSSIDs. The `escalation` field says which.
- `closed`: after the gap, carrying the final summary.

Each alert still fires `kismet_alert` as before, now with an extra `incident_id`.

New entities:

- `event.…_wids_incident`: event types `opened`, `escalated` and `closed`.
- **Open incidents** sensor: state is the count; attributes list each open incident's summary.

On startup, the last hour of seeded alerts rebuilds open incidents without firing events. A restart in the middle of an attack therefore doesn't push again.

Limit: a tool that switches MACs during an attack opens one incident per MAC.

## 3. Rough location

### Precondition

Location needs per-sensor signal.

- Today `seenby[].signal` is type `none` / 0 dBm, because `keep_per_datasource_stats=false`.
- compose#25 turns it on.
- Until that's deployed, location reads `unknown`. I'll check the live server after you deploy it.

### Option: Sensor zones

Map each sensor host to a zone. The suggested setup:

| Host | Zone |
|---|---|
| u6l | server end |
| fhd | server end |
| fhd2 | bedroom end |

Host labels come from the existing grouping, and zone names are free text.

### Computing a location

1. For each alert that isn't a neighbor alert, the existing by-mac lookup also fetches `kismet.device.base.seenby`. This adds no extra request; it shares the existing 60 s cache.
2. For each datasource, use `last_signal` in dBm. Count it only if that source saw the device within 60 s of the alert.
3. For each zone, take the strongest signal across its sources. A weak `fhd-*` reading therefore never drags the server end down; it only helps when `u6l-*` missed the burst.
4. Compare the two strongest zones:

| Case | `location` |
|---|---|
| Lead ≥ margin (option, default 6 dB) | that zone, e.g. `server end` |
| Lead < margin | `between server end and bedroom end` |
| Only one zone heard it | `server end only` |
| No usable signal | `unknown` |

Attributes:

- `signals`: per-source dBm, e.g. `{"u6l-5": -48, "fhd-5": -61, "fhd2-5": -73}`.
- `location_margin_db`: the lead of the strongest zone over the next.

Only relative strength means anything, because the radios aren't calibrated against each other. Wording stays at "end of the apartment", not distances.

Incidents keep the location from their most recent lookup.

Limit: if the attacker spoofs your AP's BSSID, Kismet merges both into one device record. The location then blends your AP and the attacker. Your APs' own position will often win, so a spoofed-BSSID incident near the server end proves little.

## 4. Push automation

`automation-kismet-wids-alert-push.yaml` changes:

- It triggers on `kismet_incident` instead of `kismet_alert`.
- It pushes on `opened` or `escalated` when severity is at least high.
- It doesn't push incidents marked `neighbor`; those never open anyway.
- Title: `WIDS {types joined} ({severity}) – {location}`.
- Body: count, transmitter, targets and channels.
- Tag `kismet-incident-{id}`, so an escalation replaces the earlier notice on the phone.

The per-type throttle and the `input_text.kismet_wids_push_log` helper go away: the incident gap does the throttling. You can delete the helper after installing the new automation.

I'll hand you the new YAML. I won't change the live automation myself.

## 5. Not in scope

- Triangulation or distances.
- Calibration offsets per radio. They could be added later as a per-host dB offset if one sensor reads consistently hot.
- Grouping across different MACs.

## Addendum (0.3.2): one incident per attack on your network

A live test burst against both APs opened one incident per spoofed BSSID. Since 0.3.2, an alert involving your own network, from a transmitter with no open incident, joins an open own-network incident that was active in the last 60 s (`ATTACK_MERGE_WINDOW`). The incident gains `transmitters` (all grouping MACs); `transmitter` stays the first. Non-own transmitters are never merged.

