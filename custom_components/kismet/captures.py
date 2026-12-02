"""Capture copies in HA: a media-browser source and an authenticated download view.

HA's own local media source only lists audio, video and images, so ``.pcapng`` files in
``media/kismet`` are invisible there. This source lists them (one folder per capture)
and resolves each file to ``/api/kismet/captures/<label>/<file>``, which needs a logged-in
user (the media browser signs the link) and is always sent as a download.
"""

from __future__ import annotations

from datetime import UTC, datetime
from http import HTTPStatus
import logging
from pathlib import Path
import re

from aiohttp import hdrs, web
from homeassistant.components import websocket_api
from homeassistant.components.http import KEY_HASS_USER, HomeAssistantView
from homeassistant.core import HomeAssistant, callback
from homeassistant.util.hass_dict import HassKey
import voluptuous as vol

from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)
DATA_CAPTURES_ROOT: HassKey[Path] = HassKey(f"{DOMAIN}_captures_root")
FALLBACK_SUBDIR = "kismet_captures"

MEDIA_SUBDIR = "kismet"
PCAP_MIME = "application/vnd.tcpdump.pcap"
URL_PREFIX = "/api/kismet/captures"
# The dashboard card (www/kismet-captures-card.js), loaded on every frontend page.
STATIC_URL = "/kismet_static"
CARD_FILE = "kismet-captures-card.js"
MAX_LISTED = 50
# Same character rules as Kismet snapshot labels; files are <hex mac>.pcapng.
_LABEL = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}$")
_FILE = re.compile(r"^[A-Za-z0-9_-]{1,64}\.pcapng$")


def _media_root(hass: HomeAssistant) -> Path:
    media = hass.config.media_dirs.get("local") or hass.config.path("media")
    return Path(media) / MEDIA_SUBDIR


def captures_root(hass: HomeAssistant) -> Path:
    """Where capture copies live: ``<media>/kismet``, or the fallback picked earlier."""
    return hass.data.get(DATA_CAPTURES_ROOT) or _media_root(hass)


def pick_captures_root(hass: HomeAssistant) -> Path:
    """Choose a writable folder once; runs in the executor.

    ``<media>/kismet`` is preferred. Container installs often mount ``/media`` read-only
    or owned by another user; then ``<config>/kismet_captures`` is used instead.
    """
    for root in (_media_root(hass), Path(hass.config.path(FALLBACK_SUBDIR))):
        try:
            root.mkdir(parents=True, exist_ok=True)
            probe = root / ".write-test"
            probe.write_bytes(b"")
            probe.unlink()
        except OSError as err:
            _LOGGER.info("Kismet captures can't use %s: %s", root, err)
            continue
        hass.data[DATA_CAPTURES_ROOT] = root
        return root
    raise OSError("no writable folder for Kismet capture copies")


def safe_path(root: Path, label: str, name: str | None = None) -> Path | None:
    """The capture folder or file, or None if the names aren't ones we write."""
    if not _LABEL.match(label) or ".." in label:
        return None
    path = root / label
    if name is not None:
        if not _FILE.match(name):
            return None
        path = path / name
    return path


def list_captures(root: Path) -> list[tuple[str, float]]:
    """(label, mtime) of capture folders, newest first. Runs in the executor."""
    if not root.is_dir():
        return []
    found = [
        (p.name, p.stat().st_mtime)
        for p in root.iterdir()
        if p.is_dir() and _LABEL.match(p.name)
    ]
    return sorted(found, key=lambda x: x[1], reverse=True)


def list_files(folder: Path) -> list[tuple[str, int]]:
    """(name, size) of pcapng files in a capture folder. Runs in the executor."""
    if not folder.is_dir():
        return []
    return sorted(
        (p.name, p.stat().st_size)
        for p in folder.iterdir()
        if p.is_file() and _FILE.match(p.name)
    )


def capture_index(root: Path, limit: int = MAX_LISTED) -> list[dict]:
    """Newest captures with their files, for the dashboard card. Runs in the executor."""
    return [
        {
            "label": label,
            "time": datetime.fromtimestamp(mtime, tz=UTC).isoformat(),
            "files": [
                {"name": name, "size": size, "url": f"{URL_PREFIX}/{label}/{name}"}
                for name, size in list_files(root / label)
            ],
        }
        for label, mtime in list_captures(root)[:limit]
    ]


@websocket_api.websocket_command({vol.Required("type"): "kismet/captures"})
@websocket_api.require_admin
@websocket_api.async_response
async def ws_list_captures(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """List capture copies. The card signs each url with auth/sign_path to download it."""
    captures = await hass.async_add_executor_job(capture_index, captures_root(hass))
    connection.send_result(msg["id"], {"captures": captures})


@callback
def async_register_websocket(hass: HomeAssistant) -> None:
    """Register the captures websocket command."""
    websocket_api.async_register_command(hass, ws_list_captures)


def describe(label: str, mtime: float) -> str:
    """Folder title for the media browser."""
    when = datetime.fromtimestamp(mtime, tz=UTC).astimezone().strftime("%Y-%m-%d %H:%M")
    return f"{when} · {label}"


class KismetCaptureView(HomeAssistantView):
    """Serve capture copies as downloads to logged-in users."""

    url = URL_PREFIX + "/{label}/{name}"
    name = f"api:{DOMAIN}:captures"
    requires_auth = True

    def __init__(self, hass: HomeAssistant) -> None:
        self.hass = hass

    async def get(self, request: web.Request, label: str, name: str) -> web.StreamResponse:
        """Return the file to an admin user, or 403/404."""
        user = request.get(KEY_HASS_USER)
        if user is None or not user.is_admin:
            return web.Response(status=HTTPStatus.FORBIDDEN)
        path = safe_path(captures_root(self.hass), label, name)
        if path is None or not await self.hass.async_add_executor_job(path.is_file):
            return web.Response(status=HTTPStatus.NOT_FOUND)
        return web.FileResponse(
            path,
            headers={
                hdrs.CONTENT_TYPE: PCAP_MIME,
                hdrs.CONTENT_DISPOSITION: f'attachment; filename="{label}-{name}"',
            },
        )
