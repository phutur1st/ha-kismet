"""Rough transmitter location from which sensor hears it best.

Needs Kismet's per-datasource signal (``keep_per_datasource_stats=true``); without it every
``seenby`` signal is type ``none`` and the location is ``unknown``. The radios are not
calibrated against each other, so only the relative strength between zones means anything.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

from .models import Datasource, SensorHost

# A sensor's reading counts only if it heard the transmitter this close to the alert.
SEEN_WINDOW = 60.0
UNKNOWN = "unknown"

_ZONE_ENTRY = re.compile(r"^\s*([^:=#]+?)\s*[:=]\s*([^:=#]+?)\s*$")
# Entries may be on separate lines or separated by commas or semicolons.
_ZONE_SPLIT = re.compile(r"[\n,;]")


@dataclass(frozen=True, slots=True)
class Location:
    """Where a transmitter probably is."""

    label: str
    zone: str | None
    margin_db: float | None
    signals: tuple[tuple[str, int], ...]

    def as_event_data(self) -> dict[str, Any]:
        """Fields added to alert and incident payloads."""
        return {
            "location": self.label,
            "location_margin_db": self.margin_db,
            "signals": dict(self.signals),
        }


def parse_zones(text: str) -> dict[str, str]:
    """Parse ``sensor: zone`` entries, one per line or separated by ``,`` or ``;``.

    Blank entries and ``#`` comments are skipped. Raises ValueError naming the first
    entry it cannot read.
    """
    zones: dict[str, str] = {}
    lines = [line.split("#", 1)[0] for line in (text or "").splitlines()]
    for entry in _ZONE_SPLIT.split("\n".join(lines)):
        if not entry.strip():
            continue
        match = _ZONE_ENTRY.match(entry)
        if match is None:
            raise ValueError(entry.strip())
        zones[match.group(1)] = match.group(2)
    return zones


def source_zones(
    sources: dict[str, Datasource],
    host_of: dict[str, str | None],
    hosts: dict[str, SensorHost],
    zones: dict[str, str],
) -> dict[str, tuple[str, str | None]]:
    """Map datasource uuid -> (name, zone).

    A zone line may name a datasource (``fhd2-5``) or a sensor host label (``fhd2``); the
    datasource name wins.
    """
    result: dict[str, tuple[str, str | None]] = {}
    for uuid, src in sources.items():
        zone = zones.get(src.name)
        if zone is None:
            host = hosts.get(host_of.get(uuid) or "")
            if host is not None:
                zone = zones.get(host.label)
        result[uuid] = (src.name, zone)
    return result


def _seenby(device: dict[str, Any]) -> list[dict[str, Any]]:
    raw = device.get("kismet.device.base.seenby")
    if isinstance(raw, dict):
        raw = list(raw.values())
    if not isinstance(raw, list):
        return []
    return [s for s in raw if isinstance(s, dict)]


def _dbm(seen: dict[str, Any]) -> int | None:
    signal = seen.get("kismet.common.seenby.signal")
    if not isinstance(signal, dict):
        return None
    if signal.get("kismet.common.signal.type") != "dbm":
        return None
    try:
        value = int(signal.get("kismet.common.signal.last_signal") or 0)
    except (TypeError, ValueError):
        return None
    # Kismet reports 0 when it has no reading.
    return value if value < 0 else None


def sensor_signals(
    devices: list[dict[str, Any]],
    sources: dict[str, tuple[str, str | None]],
    at: float,
) -> dict[str, int]:
    """Strongest recent dBm per datasource name, from a by-mac result."""
    signals: dict[str, int] = {}
    for dev in devices:
        phy = str(dev.get("kismet.device.base.phyname", "") or "")
        if phy and phy != "IEEE802.11":
            continue
        for seen in _seenby(dev):
            uuid = str(seen.get("kismet.common.seenby.uuid", "") or "")
            if uuid not in sources:
                continue
            try:
                last = float(seen.get("kismet.common.seenby.last_time") or 0)
            except (TypeError, ValueError):
                continue
            if last < at - SEEN_WINDOW:
                continue
            dbm = _dbm(seen)
            if dbm is None:
                continue
            name = sources[uuid][0]
            signals[name] = max(dbm, signals.get(name, dbm))
    return signals


def locate(
    devices: list[dict[str, Any]],
    sources: dict[str, tuple[str, str | None]],
    at: float,
    margin: float,
) -> Location:
    """Compare the strongest reading of each zone."""
    signals = sensor_signals(devices, sources, at)
    zone_of = dict(sources.values())
    best: dict[str, int] = {}
    for name, dbm in signals.items():
        zone = zone_of.get(name)
        if zone is not None:
            best[zone] = max(dbm, best.get(zone, dbm))
    ordered = sorted(signals.items(), key=lambda kv: (-kv[1], kv[0]))
    ranked = sorted(best.items(), key=lambda kv: (-kv[1], kv[0]))
    if not ranked:
        return Location(UNKNOWN, None, None, tuple(ordered))
    top_zone, top = ranked[0]
    if len(ranked) == 1:
        return Location(f"{top_zone} only", top_zone, None, tuple(ordered))
    second_zone, second = ranked[1]
    lead = float(top - second)
    if lead >= margin:
        return Location(top_zone, top_zone, lead, tuple(ordered))
    return Location(f"between {top_zone} and {second_zone}", None, lead, tuple(ordered))
