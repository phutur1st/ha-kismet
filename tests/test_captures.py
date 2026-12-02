"""Capture copies in the media browser and the authenticated download view."""

from __future__ import annotations

from http import HTTPStatus

from homeassistant.components import media_source
from homeassistant.core import HomeAssistant
import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.kismet.captures import safe_path

from .conftest import FakeKismet
from .test_init import setup

LABEL = "9041b2e6075f-1796221160-20261202-142154"


@pytest.fixture
async def captures(hass: HomeAssistant, tmp_path, kismet: FakeKismet,
                   config_entry: MockConfigEntry):
    """Two capture folders with pcapng files (and junk that must stay hidden)."""
    hass.config.media_dirs = {"local": str(tmp_path)}
    root = tmp_path / "kismet"
    (root / LABEL).mkdir(parents=True)
    (root / LABEL / "9041b2e6075f.pcapng").write_bytes(b"\x0a\x0d\x0d\x0a" + b"x" * 2000)
    (root / LABEL / "notes.txt").write_text("hidden")
    (root / "older-capture").mkdir()
    (root / "older-capture" / "020000000066.pcapng").write_bytes(b"pcap")
    (tmp_path / "secret.txt").write_text("outside")
    await setup(hass, config_entry)
    return root


async def test_media_browser_lists_captures(hass: HomeAssistant, captures) -> None:
    root_item = await media_source.async_browse_media(hass, "media-source://kismet")
    assert root_item.title == "Kismet captures"
    labels = [c.identifier for c in root_item.children]
    assert set(labels) == {LABEL, "older-capture"}

    folder = await media_source.async_browse_media(hass, f"media-source://kismet/{LABEL}")
    assert [(c.identifier, c.can_play) for c in folder.children] == [
        (f"{LABEL}/9041b2e6075f.pcapng", True)
    ]
    assert folder.children[0].title == "9041b2e6075f.pcapng (2 kB)"

    resolved = await media_source.async_resolve_media(
        hass, f"media-source://kismet/{LABEL}/9041b2e6075f.pcapng", None
    )
    assert resolved.url == f"/api/kismet/captures/{LABEL}/9041b2e6075f.pcapng"
    assert resolved.mime_type == "application/vnd.tcpdump.pcap"

    for bad in (f"{LABEL}/notes.txt", "../secret.txt", f"{LABEL}/../../secret.txt"):
        with pytest.raises(media_source.Unresolvable):
            await media_source.async_resolve_media(hass, f"media-source://kismet/{bad}", None)


async def test_download_needs_login_and_is_an_attachment(
    hass: HomeAssistant, captures, hass_client, hass_client_no_auth
) -> None:
    url = f"/api/kismet/captures/{LABEL}/9041b2e6075f.pcapng"
    anonymous = await hass_client_no_auth()
    assert (await anonymous.get(url)).status == HTTPStatus.UNAUTHORIZED

    client = await hass_client()
    resp = await client.get(url)
    assert resp.status == HTTPStatus.OK
    assert resp.headers["Content-Type"] == "application/vnd.tcpdump.pcap"
    assert resp.headers["Content-Disposition"].startswith("attachment;")
    assert (await resp.read()).startswith(b"\x0a\x0d\x0d\x0a")

    for bad in (f"{LABEL}/notes.txt", "..%2F..%2Fsecret.txt/x.pcapng", f"{LABEL}/missing.pcapng"):
        # HA's HTTP layer refuses encoded traversal (400) before the view; the view 404s.
        assert (await client.get(f"/api/kismet/captures/{bad}")).status in (
            HTTPStatus.BAD_REQUEST, HTTPStatus.NOT_FOUND
        )


@pytest.mark.parametrize(
    ("label", "name", "ok"),
    [(LABEL, "a.pcapng", True), (LABEL, None, True), ("..", None, False),
     ("a..b", None, False), (LABEL, "../x.pcapng", False), (LABEL, "x.txt", False),
     (".hidden", None, False)],
)
def test_safe_path(tmp_path, label, name, ok) -> None:
    assert (safe_path(tmp_path, label, name) is not None) is ok
