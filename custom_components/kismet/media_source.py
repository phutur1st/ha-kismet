"""Kismet packet captures in the media browser (a listing; downloads are in the card)."""

from __future__ import annotations

from homeassistant.components.media_player import BrowseError, MediaClass
from homeassistant.components.media_source import (
    BrowseMediaSource,
    MediaSource,
    MediaSourceItem,
    PlayMedia,
    Unresolvable,
)
from homeassistant.core import HomeAssistant

from .captures import (
    PCAP_MIME,
    URL_PREFIX,
    captures_root,
    describe,
    list_captures,
    list_files,
    safe_path,
)
from .const import DOMAIN


async def async_get_media_source(hass: HomeAssistant) -> KismetCaptureSource:
    """Set up the captures media source."""
    return KismetCaptureSource(hass)


def _size(size: int) -> str:
    return f"{size / 1_048_576:.1f} MB" if size >= 1_048_576 else f"{size / 1024:.0f} kB"


class KismetCaptureSource(MediaSource):
    """One folder per capture; each transmitter's .pcapng downloads when picked."""

    name = "Kismet captures"

    def __init__(self, hass: HomeAssistant) -> None:
        super().__init__(DOMAIN)
        self.hass = hass

    async def async_resolve_media(self, item: MediaSourceItem) -> PlayMedia:
        """A signed download link for one file."""
        label, _, name = (item.identifier or "").partition("/")
        path = safe_path(captures_root(self.hass), label, name or None)
        if path is None or not name or not await self.hass.async_add_executor_job(path.is_file):
            raise Unresolvable(f"No capture file {item.identifier}")
        return PlayMedia(f"{URL_PREFIX}/{label}/{name}", PCAP_MIME, path=path)

    async def async_browse_media(self, item: MediaSourceItem) -> BrowseMediaSource:
        """Captures, newest first; or the files in one capture."""
        root = captures_root(self.hass)
        if not item.identifier:
            captures = await self.hass.async_add_executor_job(list_captures, root)
            return BrowseMediaSource(
                domain=DOMAIN,
                identifier=None,
                media_class=MediaClass.DIRECTORY,
                media_content_type="",
                title=self.name,
                can_play=False,
                can_expand=True,
                children_media_class=MediaClass.DIRECTORY,
                children=[
                    BrowseMediaSource(
                        domain=DOMAIN,
                        identifier=label,
                        media_class=MediaClass.DIRECTORY,
                        media_content_type="",
                        title=describe(label, mtime),
                        can_play=False,
                        can_expand=True,
                    )
                    for label, mtime in captures
                ],
            )
        label = item.identifier
        folder = safe_path(root, label)
        if folder is None or "/" in label:
            raise BrowseError(f"Unknown capture {label}")
        files = await self.hass.async_add_executor_job(list_files, folder)
        return BrowseMediaSource(
            domain=DOMAIN,
            identifier=label,
            media_class=MediaClass.DIRECTORY,
            media_content_type="",
            title=label,
            can_play=False,
            can_expand=True,
            children_media_class=MediaClass.APP,
            children=[
                BrowseMediaSource(
                    domain=DOMAIN,
                    identifier=f"{label}/{name}",
                    media_class=MediaClass.APP,
                    media_content_type=PCAP_MIME,
                    title=f"{name} ({_size(size)})",
                    # The media panel can only play items, so files are listed but not
                    # playable; download them from the Kismet captures card.
                    can_play=False,
                    can_expand=False,
                )
                for name, size in files
            ],
        )
