"""Rough location from per-sensor signal."""

from __future__ import annotations

import pytest

from custom_components.kismet.location import (
    locate,
    parse_zones,
    sensor_signals,
    source_zones,
)
from custom_components.kismet.models import Datasource, group_sources

from .conftest import load_fixture

AT = 1764590400.0
U6L_24 = "5fe308bd-0000-0000-0000-000000000001"
U6L_5 = "5fe308bd-0000-0000-0000-000000000002"
FHD_5 = "5fe308bd-0000-0000-0000-000000000004"
FHD2_5 = "5fe308bd-0000-0000-0000-000000000006"

ZONES = {"u6l": "server end", "fhd": "server end", "fhd2": "bedroom end"}


def _zones(zones: dict[str, str] = ZONES) -> dict[str, tuple[str, str | None]]:
    sources = {
        s["kismet.datasource.uuid"]: Datasource.from_json(s)
        for s in load_fixture("all_sources.json")
    }
    hosts, host_of = group_sources(sources, {})
    return source_zones(sources, host_of, hosts, zones)


def seen(uuid: str, dbm: int, *, last: float = AT, kind: str = "dbm") -> dict:
    return {
        "kismet.common.seenby.uuid": uuid,
        "kismet.common.seenby.last_time": last,
        "kismet.common.seenby.signal": {
            "kismet.common.signal.type": kind,
            "kismet.common.signal.last_signal": dbm,
        },
    }


def device(*entries: dict) -> list[dict]:
    return [{"kismet.device.base.phyname": "IEEE802.11", "kismet.device.base.seenby": list(entries)}]


def test_parse_zones() -> None:
    text = "# where they are\nu6l: server end\n\nfhd2 = bedroom end\n"
    assert parse_zones(text) == {"u6l": "server end", "fhd2": "bedroom end"}
    assert parse_zones("") == {}
    # One line, comma separated, as typed into the options form.
    assert parse_zones("u6l: server end, fhd: server end; fhd2: bedroom end") == {
        "u6l": "server end", "fhd": "server end", "fhd2": "bedroom end"
    }
    with pytest.raises(ValueError, match="nonsense"):
        parse_zones("u6l: ok\nnonsense")
    with pytest.raises(ValueError):
        parse_zones("u6l: server end fhd: bedroom end")


def test_source_zones_by_host_and_name() -> None:
    zones = _zones({**ZONES, "fhd-5": "hallway"})
    assert zones[U6L_24] == ("u6l-24", "server end")
    assert zones[FHD2_5] == ("fhd2-5", "bedroom end")
    assert zones[FHD_5] == ("fhd-5", "hallway")


@pytest.mark.parametrize(
    ("entries", "label", "margin"),
    [
        # u6l clearly strongest; fhd's weaker reading does not drag the zone down.
        ((seen(U6L_5, -48), seen(FHD_5, -70), seen(FHD2_5, -73)), "server end", 25.0),
        # fhd catches what u6l missed.
        ((seen(FHD_5, -60), seen(FHD2_5, -75)), "server end", 15.0),
        ((seen(U6L_5, -62), seen(FHD2_5, -59)), "between bedroom end and server end", 3.0),
        ((seen(FHD2_5, -50),), "bedroom end only", None),
        ((), "unknown", None),
        # No per-source stats yet: type none / 0 dBm.
        ((seen(U6L_5, 0, kind="none"), seen(FHD2_5, 0, kind="none")), "unknown", None),
        # A sensor that last heard it long before the alert doesn't count.
        ((seen(U6L_5, -40, last=AT - 600), seen(FHD2_5, -70)), "bedroom end only", None),
    ],
)
def test_locate(entries, label, margin) -> None:
    loc = locate(device(*entries), _zones(), AT, 6)
    assert loc.label == label
    assert loc.margin_db == margin


def test_signals_strongest_per_source_and_dict_seenby() -> None:
    devices = [
        {"kismet.device.base.phyname": "IEEE802.11",
         "kismet.device.base.seenby": {"1": seen(U6L_5, -60)}},
        {"kismet.device.base.phyname": "IEEE802.11",
         "kismet.device.base.seenby": [seen(U6L_5, -55), seen("unknown-uuid", -30)]},
        {"kismet.device.base.phyname": "Bluetooth",
         "kismet.device.base.seenby": [seen(U6L_24, -20)]},
    ]
    assert sensor_signals(devices, _zones(), AT) == {"u6l-5": -55}
    loc = locate(devices, _zones(), AT, 6)
    assert loc.as_event_data() == {
        "location": "server end only",
        "location_margin_db": None,
        "signals": {"u6l-5": -55},
    }
