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
        (f"{LABEL}/9041b2e6075f.pcapng", False)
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
    hass: HomeAssistant, captures, hass_client, hass_client_no_auth, hass_admin_user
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


async def test_unwritable_media_falls_back_and_capture_survives(
    hass: HomeAssistant, kismet: FakeKismet, admin_entry: MockConfigEntry, tmp_path,
    frozen,
) -> None:
    """/media not writable (container mounts): copies go to <config>/kismet_captures."""
    from unittest.mock import patch

    from .test_alerts import alert_frame, push
    from .test_control import ATTACKER, call

    media = tmp_path / "media"
    media.mkdir()
    media.chmod(0o500)
    hass.config.media_dirs = {"local": str(media)}
    hass.config.config_dir = str(tmp_path / "config")
    key = "4202770D00000000_020000000066"
    kismet.devices[ATTACKER] = [
        {"kismet.device.base.phyname": "IEEE802.11", "kismet.device.base.key": key}
    ]
    kismet.pcap_chunks[key] = [b"pcap"]
    try:
        await setup(hass, admin_entry)
        await push(hass, kismet, alert_frame("DEAUTHFLOOD", severity=15, transmitter_mac=ATTACKER))
        result = await call(hass, "capture", {"mac": [ATTACKER], "label": "fallback"},
                            return_response=True)
        expected = tmp_path / "config" / "kismet_captures" / "fallback" / "020000000066.pcapng"
        assert result["ha_files"] == [str(expected)]
        listed = await media_source.async_browse_media(hass, "media-source://kismet")
        assert [c.identifier for c in listed.children] == ["fallback"]

        # Even if writing fails outright, the server capture still succeeds.
        with patch(
            "custom_components.kismet.control.KismetControl._prepare_media",
            side_effect=PermissionError("denied"),
        ):
            result = await call(hass, "capture", {"mac": [ATTACKER], "label": "nocopy"},
                                return_response=True)
        assert result["ha_files"] == []
        assert result["pre_path"].endswith("nocopy/pre.pcapng")
        assert await hass.config_entries.async_unload(admin_entry.entry_id)
    finally:
        media.chmod(0o700)


async def test_download_refuses_non_admin(
    hass: HomeAssistant, captures, hass_client, hass_admin_user
) -> None:
    hass_admin_user.groups = []  # demote the test user
    client = await hass_client()
    resp = await client.get(f"/api/kismet/captures/{LABEL}/9041b2e6075f.pcapng")
    assert resp.status == HTTPStatus.FORBIDDEN


async def test_websocket_lists_captures_for_admins(
    hass: HomeAssistant, captures, hass_ws_client, hass_admin_user
) -> None:
    ws = await hass_ws_client(hass)
    await ws.send_json({"id": 1, "type": "kismet/captures"})
    msg = await ws.receive_json()
    assert msg["success"]
    first = msg["result"]["captures"][0]
    assert {c["label"] for c in msg["result"]["captures"]} == {LABEL, "older-capture"}
    files = {f["name"]: f for c in msg["result"]["captures"] for f in c["files"]}
    assert files["9041b2e6075f.pcapng"]["url"] == f"/api/kismet/captures/{LABEL}/9041b2e6075f.pcapng"
    assert "notes.txt" not in files
    assert first["time"]

    hass_admin_user.groups = []
    await ws.send_json({"id": 2, "type": "kismet/captures"})
    msg = await ws.receive_json()
    assert not msg["success"]
    assert msg["error"]["code"] == "unauthorized"


async def test_card_is_served_and_loaded(hass: HomeAssistant, captures, hass_client) -> None:
    client = await hass_client()
    resp = await client.get("/kismet_static/kismet-captures-card.js")
    assert resp.status == HTTPStatus.OK
    assert "kismet-captures-card" in await resp.text()


async def test_delete_removes_kismet_and_ha_copies(
    hass: HomeAssistant, kismet: FakeKismet, admin_entry: MockConfigEntry, tmp_path,
    hass_ws_client, hass_admin_user,
) -> None:
    """Delete asks Kismet first, then removes HA's folder, and records who did it."""
    from pytest_homeassistant_custom_component.common import async_capture_events

    from .test_control import call

    hass.config.media_dirs = {"local": str(tmp_path)}
    await setup(hass, admin_entry)
    # A capture without transmitters still gets a (empty) folder, so the card lists it.
    await call(hass, "capture", {"label": "to-delete"}, return_response=True)
    folder = tmp_path / "kismet" / "to-delete"
    assert folder.is_dir()
    events = async_capture_events(hass, "kismet_capture")

    ws = await hass_ws_client(hass)
    await ws.send_json({"id": 1, "type": "kismet/delete_capture", "label": "to-delete"})
    msg = await ws.receive_json()
    assert msg["success"], msg
    assert msg["result"] == {"label": "to-delete", "kismet": "deleted", "ha_deleted": True}
    assert ("delete", "to-delete") in kismet.admin_calls
    assert not folder.exists()
    assert events[-1].data["action"] == "deleted"
    assert events[-1].context.user_id == hass_admin_user.id

    # Again: Kismet's copy is gone and HA has nothing left.
    await ws.send_json({"id": 2, "type": "kismet/delete_capture", "label": "to-delete"})
    msg = await ws.receive_json()
    assert msg["result"]["kismet"] == "missing"
    assert msg["result"]["ha_deleted"] is False

    # Bad labels never reach Kismet or the disk.
    for i, label in enumerate(["../secret", "a/b", ".hidden", ""], start=3):
        await ws.send_json({"id": i, "type": "kismet/delete_capture", "label": label})
        msg = await ws.receive_json()
        assert not msg["success"]
        assert msg["error"]["code"] == "invalid_label"
    assert [c for c in kismet.admin_calls if c[0] == "delete"] == [
        ("delete", "to-delete"), ("delete", "to-delete")
    ]

    hass_admin_user.groups = []
    await ws.send_json({"id": 10, "type": "kismet/delete_capture", "label": "x"})
    msg = await ws.receive_json()
    assert msg["error"]["code"] == "unauthorized"
    assert await hass.config_entries.async_unload(admin_entry.entry_id)


async def test_delete_keeps_going_when_kismet_cannot(
    hass: HomeAssistant, kismet: FakeKismet, admin_entry: MockConfigEntry, tmp_path,
    hass_ws_client,
) -> None:
    """An unpatched Kismet (no delete route) still lets HA delete its own copy."""
    from custom_components.kismet.api import KismetCommandError

    hass.config.media_dirs = {"local": str(tmp_path)}
    (tmp_path / "kismet" / "old").mkdir(parents=True)
    await setup(hass, admin_entry)
    kismet.admin_error = KismetCommandError("HTTP 404: <html>", status=404, body="<html>")
    ws = await hass_ws_client(hass)
    await ws.send_json({"id": 1, "type": "kismet/delete_capture", "label": "old"})
    msg = await ws.receive_json()
    assert msg["result"] == {"label": "old", "kismet": "unsupported", "ha_deleted": True}

    (tmp_path / "kismet" / "old2").mkdir()
    kismet.admin_error = KismetCommandError("HTTP 500: boom", status=500)
    await ws.send_json({"id": 2, "type": "kismet/delete_capture", "label": "old2"})
    msg = await ws.receive_json()
    assert msg["result"]["kismet"] == "error"
    assert msg["result"]["detail"] == "HTTP 500: boom"
    assert msg["result"]["ha_deleted"] is True
    kismet.admin_error = None
    assert await hass.config_entries.async_unload(admin_entry.entry_id)


async def test_delete_without_admin_key_removes_only_ha_copy(
    hass: HomeAssistant, captures, hass_ws_client, kismet: FakeKismet
) -> None:
    ws = await hass_ws_client(hass)
    await ws.send_json({"id": 1, "type": "kismet/delete_capture", "label": LABEL})
    msg = await ws.receive_json()
    assert msg["result"] == {"label": LABEL, "kismet": "no_admin_key", "ha_deleted": True}
    assert not (captures / LABEL).exists()
    assert (captures / "older-capture").is_dir()
    assert kismet.admin_calls == []


def test_remove_capture_never_leaves_the_root(tmp_path) -> None:
    from custom_components.kismet.captures import remove_capture

    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.pcapng").write_bytes(b"x")
    (root / "link").symlink_to(outside, target_is_directory=True)
    assert remove_capture(root, "link") is False
    assert (outside / "keep.pcapng").exists()
    assert remove_capture(root, "..") is False
    assert remove_capture(root, "missing") is False
