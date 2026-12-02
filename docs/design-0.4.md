# 0.4.0 design: delete captures, and "What happened" for incidents and alerts

Status: built in 0.4.0. The Kismet delete route is a build patch in phutur1st/compose.

## 1. Deleting captures

### What exists today

A capture lives in two places:

| Copy | Where | Who can remove it now |
| --- | --- | --- |
| Kismet's snapshot | hlos `/stack/kismet/data/captures/<label>/` (`pre.pcapng`, `post.pcapng`) | Only Kismet's own prune: older than 14 days, or over 2 GB in total |
| HA's copy | `/media/kismet/<label>/` (or `<config>/kismet_captures/<label>/`) | Nothing yet |

Kismet 2026-10-R1 has no endpoint to list or delete saved snapshots. The only
pcapng-ring route is `POST /logging/pcapng_ring/snapshot/<label>.cmd`. The prune thread
deletes snapshot folders with an internal `remove_dir_recursive()`, but no HTTP route
reaches it. HA can't reach hlos's disk.

### Proposal

**A. HA copy (no compose change).**

- New admin-only websocket command `kismet/delete_capture` with `{label}`.
- It checks the label with the same `safe_path()` rule as downloads, then removes that one
  folder under the captures root. It never follows links out of the root.
- The captures card gets a **Delete** button on each capture.
- The button opens a confirmation first: "Delete capture `<label>`? This removes the HA copy
  and Kismet's copy. It can't be undone." It offers Cancel and Delete.
- A `kismet_capture` event with `action: deleted` is fired, so the logbook records who
  deleted what (the user's context is kept).

**B. Kismet's snapshot (recommended: a small patch to our Kismet build).**

- Our Kismet image is already built from source (`hlos/kismet/Dockerfile`, tag
  2026-10-R1, pinned commit).
- Add one patch file, `hlos/kismet/patches/pcapng-ring-delete.patch`, applied with
  `git apply` before `./configure`. It registers:
  ```
  POST /logging/pcapng_ring/delete/<label>.cmd     (admin role, LOGON_ROLE)
  ```
- The handler checks the label with Kismet's existing `validate_snapshot_label()` (no `..`,
  no leading or trailing dot, `[A-Za-z0-9_.-]` only, at most 64 characters).
- It then calls the existing `remove_dir_recursive(persist_dir + "/" + label)` under the
  same lock the prune thread uses.
- It returns `{"label", "deleted": true}`, 404 if there's no such snapshot, and 400 for a
  bad label. That's about 40 lines of C++, reusing code that's already there.
- Auth is the admin key HA already holds. There's no new port, container or secret.
- It could later go upstream as a PR to kismetwireless/kismet.
- HA calls this endpoint first and then deletes its own copy.
- If Kismet answers 404 (already pruned) or the endpoint is missing (an unpatched Kismet),
  HA still deletes its copy and says so: "Kismet's copy wasn't deleted: …".

**Rejected alternatives**

- *An HTTP delete endpoint in the `kismet-alerts` container.* It would need a new published
  port and its own auth for a destructive action.
- *Only HA's copy, and let Kismet prune its own after 14 days.* This is the fallback if you
  don't want the Kismet patch: A alone works. The dialog would then say "Kismet keeps its
  copy until it's pruned (14 days)."

**Compose PR** (to phutur1st/compose; you merge it): the patch file, two Dockerfile lines,
and a README note. It needs a rebuild of the `kismet` service, which restarts Kismet.

## 2. "What happened" in Activity details

### What HA reads

The box isn't a text field. In frontend 20261028.8 (`dialog-logbook-detail` →
`ha-logbook-chain`), it draws a **cause chain** from the logbook entry's *context*:

- the user who did it,
- the automation or script run,
- the state change that triggered it,
- or an *integration* origin: the entry's `context_domain` and `context_name`.

The logbook fills those from the **first event recorded in the same context**, when that
event type has a `logbook` describer. "No cause was recorded" means there's nothing to show.
Today our event entities write their state in a fresh context of their own.

### Proposal

1. **Fire the bus event and update the entity in one context.**
   - `AlertHub` creates a `Context()` and fires `kismet_alert` / `kismet_incident` with it.
   - It passes that context to the listeners.
   - The event entities call `async_set_context(ctx)` before writing their state.
   - The push automation's runs already chain off that event, so they keep working.
2. **Add `logbook.py`** with `async_describe_events` for `kismet_incident` and
   `kismet_alert`. HA then shows our summary as the cause.

What the box will show (one line; HA cuts it with "…" when the dialog is narrow, so the most
important part comes first):

- Alert: **BCASTDISCON medium · 10:2C:B1:F5:F6:64 · Server Room**
- Incident: **Opened · DEAUTHFLOOD, BCASTDISCON ×7 · 10:2C:B1:F5:F6:64 · Server Room**

The full description becomes the event's logbook message:

- Alert: header, severity, the Kismet text, transmitter, nearest zone.
- Incident: phase, alert types, count, targets, transmitters, zone.

That message appears as its own row in the **Activity** panel. Clicking it shows the whole
text in the "Event" line of the same dialog. Dashboard logbook cards filtered to the Kismet
entities don't get extra rows: HA loads same-context events there only to explain causes.

**Trade-off to decide:** neighbor alerts (other people's networks) also fire `kismet_alert`.
Once the event type has a describer, they'd show in the unfiltered Activity panel as well.
Options:

- *(recommended)* neighbor alerts fire a separate `kismet_neighbor_alert` bus event, and
  `kismet_alert` carries only alerts that matter. This breaks any automation of yours that
  reads neighbor alerts from `kismet_alert`. Your two automations use `kismet_incident`, so
  they aren't affected.
- keep one event type and accept neighbor rows in the Activity panel.

This only applies to new activity. Entries recorded before the update keep "No cause was
recorded".
