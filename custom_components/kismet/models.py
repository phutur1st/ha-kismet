"""Parsed views of Kismet JSON objects."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
import ipaddress
import re
from typing import TYPE_CHECKING, Any

from .const import NULL_MAC, SEVERITY_MAP

if TYPE_CHECKING:
    from .location import Location

_IP_TOKEN = re.compile(r"[0-9A-Fa-f:.]+")
_SEPARATORS = "-_. "


def parse_remote_ip(value: Any) -> str | None:
    """Extract an IP from ``kismet.datasource.remote_ip``.

    Kismet formats this as ``"WS 192.0.2.5"`` for websocket sources, a bare address for
    TCP sources and ``"PID 123"`` for local IPC sources.
    """
    if not isinstance(value, str):
        return None
    for token in _IP_TOKEN.findall(value):
        try:
            addr = ipaddress.ip_address(token)
        except ValueError:
            continue
        if addr.is_unspecified:
            return None
        return str(addr)
    return None


def _rrd_minute_sum(rrd: Any) -> int | None:
    if not isinstance(rrd, dict):
        return None
    vec = rrd.get("kismet.common.rrd.minute_vec")
    if not isinstance(vec, list):
        return None
    try:
        return int(sum(float(v) for v in vec))
    except (TypeError, ValueError):
        return None


def _channel_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    return []


@dataclass(slots=True)
class Datasource:
    """A Kismet datasource."""

    uuid: str
    name: str
    running: bool
    paused: bool
    error: bool
    error_reason: str
    warning: str
    remote: bool
    remote_ip: str | None
    hardware: str
    interface: str
    channel: str
    hopping: bool
    hop_rate: float
    hop_channels: list[str]
    num_packets: int
    packets_per_minute_rrd: int | None
    raw: dict[str, Any] = field(repr=False)

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> Datasource:
        """Build from an all_sources entry."""
        remote_raw = data.get("kismet.datasource.remote_ip")
        return cls(
            uuid=str(data.get("kismet.datasource.uuid", "")),
            name=str(data.get("kismet.datasource.name", "")),
            running=bool(data.get("kismet.datasource.running", 0)),
            paused=bool(data.get("kismet.datasource.paused", 0)),
            error=bool(data.get("kismet.datasource.error", 0)),
            error_reason=str(data.get("kismet.datasource.error_reason", "") or ""),
            warning=str(data.get("kismet.datasource.warning", "") or ""),
            remote=bool(data.get("kismet.datasource.remote", 0)),
            remote_ip=parse_remote_ip(remote_raw),
            hardware=str(data.get("kismet.datasource.hardware", "") or ""),
            interface=str(
                data.get("kismet.datasource.capture_interface")
                or data.get("kismet.datasource.interface")
                or ""
            ),
            channel=str(data.get("kismet.datasource.channel", "") or ""),
            hopping=bool(data.get("kismet.datasource.hopping", 0)),
            hop_rate=float(data.get("kismet.datasource.hop_rate", 0) or 0),
            hop_channels=_channel_list(data.get("kismet.datasource.hop_channels")),
            num_packets=int(data.get("kismet.datasource.num_packets", 0) or 0),
            packets_per_minute_rrd=_rrd_minute_sum(
                data.get("kismet.datasource.packets_rrd")
            ),
            raw=data,
        )

    @property
    def is_up(self) -> bool:
        """Running, not paused and not in error."""
        return self.running and not self.paused and not self.error


def name_stem(name: str) -> str:
    """Name up to the last separator: ``fhd2-24`` -> ``fhd2``."""
    stripped = name.rstrip(_SEPARATORS)
    for i in range(len(stripped) - 1, 0, -1):
        if stripped[i] in _SEPARATORS:
            return stripped[:i].rstrip(_SEPARATORS) or stripped
    return stripped


def common_label(names: list[str]) -> str | None:
    """Longest common prefix of source names, trimmed to a separator boundary."""
    names = [n for n in names if n]
    if not names:
        return None
    if len(names) == 1:
        return name_stem(names[0]) or None
    prefix = names[0]
    for n in names[1:]:
        while not n.startswith(prefix):
            prefix = prefix[:-1]
            if not prefix:
                return None
    # Only cut at a separator unless the prefix is a whole stem of every name.
    if all(len(n) == len(prefix) or n[len(prefix)] in _SEPARATORS for n in names):
        label = prefix
    else:
        cut = max((prefix.rfind(c) for c in _SEPARATORS), default=-1)
        label = prefix[:cut] if cut > 0 else ""
    label = label.rstrip(_SEPARATORS)
    return label or None


@dataclass(slots=True)
class SensorHost:
    """A remote capture host grouping one or more datasources."""

    key: str
    ip: str | None
    label: str
    source_uuids: list[str]
    hardware: str


def group_sources(
    sources: dict[str, Datasource], known: dict[str, str]
) -> tuple[dict[str, SensorHost], dict[str, str | None]]:
    """Group remote sources by host.

    ``known`` maps source uuid -> host key from earlier polls and is updated in place, so a
    source whose remote_ip is gone (disconnected) keeps its device.

    Returns (hosts by key, uuid -> host key or None for local sources).
    """
    by_ip: dict[str, list[Datasource]] = {}
    pending: list[Datasource] = []
    for src in sources.values():
        if src.remote_ip:
            by_ip.setdefault(src.remote_ip, []).append(src)
            known[src.uuid] = src.remote_ip
        elif src.uuid in known:
            by_ip.setdefault(known[src.uuid], []).append(src)
        elif src.remote:
            pending.append(src)

    # Cold start with a source already down: match by name stem to an existing group.
    for src in pending:
        stem = name_stem(src.name)
        match = next(
            (
                ip
                for ip, members in by_ip.items()
                if any(name_stem(m.name) == stem for m in members)
            ),
            None,
        )
        if match is not None:
            by_ip[match].append(src)
            known[src.uuid] = match
        else:
            key = f"name:{stem}"
            by_ip.setdefault(key, []).append(src)

    hosts: dict[str, SensorHost] = {}
    assignment: dict[str, str | None] = {uuid: None for uuid in sources}
    for key, members in by_ip.items():
        members.sort(key=lambda s: s.name)
        ip = None if key.startswith("name:") else key
        label = common_label([m.name for m in members]) or ip or key
        hardware = next((m.hardware for m in members if m.hardware), "")
        hosts[key] = SensorHost(
            key=key,
            ip=ip,
            label=label,
            source_uuids=[m.uuid for m in members],
            hardware=hardware,
        )
        for m in members:
            assignment[m.uuid] = key
    return hosts, assignment


def _clean_mac(value: Any) -> str | None:
    if not isinstance(value, str) or not value or value == NULL_MAC:
        return None
    return value.upper()


def severity_text(level: int) -> str:
    """Kismet severity as text; unknown values round down to the nearest level."""
    if level in SEVERITY_MAP:
        return SEVERITY_MAP[level]
    lower = [k for k in SEVERITY_MAP if k <= level]
    return SEVERITY_MAP[max(lower)] if lower else "info"


_MAC = re.compile(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")


def normalize_mac(value: str) -> str:
    """``90-41-b2-e6-07-5f`` -> ``90:41:B2:E6:07:5F``. Raises ValueError if not a MAC."""
    mac = value.strip().upper().replace("-", ":")
    if not _MAC.match(mac):
        raise ValueError(value)
    return mac


@dataclass(slots=True, frozen=True)
class KismetAlert:
    """A Kismet alert (``kismet.alert.*``)."""

    header: str
    alert_class: str
    severity_level: int
    text: str
    transmitter_mac: str | None
    source_mac: str | None
    dest_mac: str | None
    other_mac: str | None
    channel: str | None
    frequency_mhz: float | None
    timestamp: float
    hash: int | None
    channel_from_device: bool = False
    own_network: bool = False
    neighbor: bool = False
    location: Location | None = None
    incident_id: str | None = None

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> KismetAlert:
        """Build from a tracked alert."""
        freq_khz = data.get("kismet.alert.frequency")
        try:
            freq = float(freq_khz) / 1000 if freq_khz else None
        except (TypeError, ValueError):
            freq = None
        try:
            level = int(data.get("kismet.alert.severity", 0) or 0)
        except (TypeError, ValueError):
            level = 0
        raw_hash = data.get("kismet.alert.hash")
        channel = data.get("kismet.alert.channel")
        return cls(
            header=str(data.get("kismet.alert.header", "") or "UNKNOWN"),
            alert_class=str(data.get("kismet.alert.class", "") or ""),
            severity_level=level,
            text=str(data.get("kismet.alert.text", "") or ""),
            transmitter_mac=_clean_mac(data.get("kismet.alert.transmitter_mac")),
            source_mac=_clean_mac(data.get("kismet.alert.source_mac")),
            dest_mac=_clean_mac(data.get("kismet.alert.dest_mac")),
            other_mac=_clean_mac(data.get("kismet.alert.other_mac")),
            # Kismet sends channel 0 (e.g. on CHANCHANGE) when it has none to report.
            channel=str(channel) if channel not in (None, "", "0", 0) else None,
            frequency_mhz=freq,
            timestamp=float(data.get("kismet.alert.timestamp", 0) or 0),
            hash=int(raw_hash) if isinstance(raw_hash, (int, float)) else None,
        )

    @property
    def device_mac(self) -> str | None:
        """The transmitter, used for device lookups and incident grouping."""
        return self.transmitter_mac or self.source_mac

    @property
    def macs(self) -> set[str]:
        """Every MAC the alert names."""
        found = (self.transmitter_mac, self.source_mac, self.dest_mac, self.other_mac)
        return {m for m in found if m}

    def with_device_channel(self, channel: str, frequency_mhz: float | None) -> KismetAlert:
        """Copy with the channel taken from the transmitter's device record."""
        return replace(
            self,
            channel=channel,
            frequency_mhz=self.frequency_mhz or frequency_mhz,
            channel_from_device=True,
        )

    @property
    def severity(self) -> str:
        """Severity as text."""
        return severity_text(self.severity_level)

    @property
    def dedup_key(self) -> tuple[Any, ...]:
        """Identity used to drop duplicates between live and backfilled alerts."""
        if self.hash is not None:
            return ("hash", self.hash, round(self.timestamp, 3))
        return ("raw", self.header, round(self.timestamp, 3), self.transmitter_mac)

    @property
    def time(self) -> datetime:
        """Timestamp as aware UTC datetime."""
        return datetime.fromtimestamp(self.timestamp, tz=UTC)

    def as_event_data(self, *, backfilled: bool = False) -> dict[str, Any]:
        """Payload for the bus event and event entity."""
        return {
            "header": self.header,
            "class": self.alert_class,
            "severity": self.severity,
            "severity_level": self.severity_level,
            "text": self.text,
            "transmitter_mac": self.transmitter_mac,
            "source_mac": self.source_mac,
            "dest_mac": self.dest_mac,
            "other_mac": self.other_mac,
            "channel": self.channel,
            "frequency_mhz": self.frequency_mhz,
            "channel_from_device": self.channel_from_device,
            "timestamp": self.time.isoformat(),
            "hash": self.hash,
            "backfilled": backfilled,
            "own_network": self.own_network,
            "neighbor": self.neighbor,
            "incident_id": self.incident_id,
            "location": self.location.label if self.location else None,
            "location_margin_db": self.location.margin_db if self.location else None,
            "signals": dict(self.location.signals) if self.location else None,
        }


def device_channel(devices: list[dict[str, Any]]) -> tuple[str, float | None] | None:
    """Channel and frequency (MHz) of the most recently seen Wi-Fi device in a by-mac result."""
    best: tuple[float, str, float | None] | None = None
    for dev in devices:
        phy = str(dev.get("kismet.device.base.phyname", "") or "")
        if phy and phy != "IEEE802.11":
            continue
        chan = dev.get("kismet.device.base.channel")
        if chan in (None, "", "0", 0):
            continue
        try:
            freq_khz = float(dev.get("kismet.device.base.frequency") or 0)
            seen = float(dev.get("kismet.device.base.last_time") or 0)
        except (TypeError, ValueError):
            freq_khz, seen = 0.0, 0.0
        if best is None or seen > best[0]:
            best = (seen, str(chan), freq_khz / 1000 if freq_khz else None)
    return None if best is None else (best[1], best[2])
