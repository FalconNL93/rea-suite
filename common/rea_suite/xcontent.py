"""Xbox 360 content packages (XContent): the files a console keeps on its storage and Xbox Live
delivers. An arcade game, a title update, downloadable content, a profile, a saved game and a
Games on Demand game are all one.

  open_package(path) -> Package      a containers.Container; `header` holds what the package says
  member(path, suffix, prefer) -> bytes   one file out of a package, by its name's end

A package is a header and a volume. The header (big-endian) starts with who signed it: `CON ` a
console (its certificate follows), `LIVE` and `PIRS` Microsoft. Then the licenses, and from 0x344
the metadata: content type, title id, versions, the volume descriptor, display names and
descriptions in UTF-16 per language, the publisher, the title's name and two PNG thumbnails.
Metadata version 2 shortens each thumbnail by 0x300 bytes for three more languages. The volume is
STFS (stfs.py: the files inside this one file) or SVOD (svod.py: a disc's file system in data
files beside it, Games on Demand).

Packages are signed, not encrypted, so no key is needed. Signatures are not verified: `info` names
the signer only. The layout is free60's STFS page and Xenia Canary's XContent structures (BSD-3;
read for facts).
"""

from __future__ import annotations

import struct
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from rea_suite import containers, stfs, svod
from rea_suite.containers import Entry, Tree
from rea_suite.spa import LANGUAGES
from rea_suite.text import decoded, printable

SIGNERS = {
    b"CON ": "a console (CON)",
    b"LIVE": "Microsoft, for Xbox Live (LIVE)",
    b"PIRS": "Microsoft, for system content (PIRS)",
}
# Where the fixed part ends: the header is read whole up to here.
HEADER_END = 0x971A
METADATA = 0x344
DESCRIPTOR = 0x379
NAMES, DESCRIPTIONS = 0x411, 0xD11
NAME_BYTES = 0x100  # one language's name or description: 128 UTF-16 units
FIRST_LANGUAGES = 9
THUMBNAIL, TITLE_THUMBNAIL = 0x171A, 0x571A
# Metadata version 2 ends each thumbnail's room early for three more languages.
THUMBNAIL_ROOM = {1: 0x4000, 2: 0x3D00}
VOLUMES = {0: "STFS", 1: "SVOD"}
PNG = b"\x89PNG\r\n\x1a\n"

# free60's list. A type decides the folder a console keeps the package in.
CONTENT_TYPES = {
    0x0000001: "Saved Game",
    0x0000002: "Marketplace Content",
    0x0000003: "Publisher",
    0x0001000: "Xbox 360 Title",
    0x0002000: "IPTV Pause Buffer",
    0x0004000: "Installed Game",
    0x0005000: "Xbox Original Game",
    0x0007000: "Game on Demand",
    0x0009000: "Avatar Item",
    0x0010000: "Profile",
    0x0020000: "Gamer Picture",
    0x0030000: "Theme",
    0x0040000: "Cache File",
    0x0050000: "Storage Download",
    0x0060000: "Xbox Saved Game",
    0x0070000: "Xbox Download",
    0x0080000: "Game Demo",
    0x0090000: "Video",
    0x00A0000: "Game Title",
    0x00B0000: "Installer",
    0x00C0000: "Game Trailer",
    0x00D0000: "Arcade Title",
    0x00E0000: "XNA",
    0x00F0000: "License Store",
    0x0100000: "Movie",
    0x0200000: "TV",
    0x0300000: "Music Video",
    0x0400000: "Game Video",
    0x0500000: "Podcast Video",
    0x0600000: "Viral Video",
    0x2000000: "Community Game",
}


class XContentError(ValueError):
    """Not a content package, or one this reader cannot or will not read."""


def _wide(raw: bytes) -> str:
    """A zero-ended UTF-16 text from the target, made printable."""
    units = len(raw) // 2
    end = next((i for i in range(units) if raw[2 * i : 2 * i + 2] == b"\0\0"), units)
    return decoded(raw[: 2 * end], "utf-16-be")


@dataclass(frozen=True)
class Header:
    """A package's header: the fields a reader or a person asks for; the rest stays in `raw`."""

    raw: bytes

    def _u32(self, at: int) -> int:
        return struct.unpack_from(">I", self.raw, at)[0]

    @property
    def magic(self) -> bytes:
        return self.raw[:4]

    @property
    def header_size(self) -> int:
        return self._u32(0x340)

    @property
    def content_type(self) -> int:
        return self._u32(METADATA)

    @property
    def metadata_version(self) -> int:
        return self._u32(0x348)

    @property
    def title_id(self) -> str:
        return f"{self._u32(0x360):08X}"

    @property
    def volume(self) -> str:
        kind = self._u32(0x3A9)
        if kind not in VOLUMES:
            raise XContentError(f"volume descriptor type {kind} (0 is STFS, 1 is SVOD)")
        return VOLUMES[kind]

    @property
    def descriptor(self) -> bytes:
        return self.raw[DESCRIPTOR : DESCRIPTOR + 0x24]

    @property
    def data_files(self) -> int:
        return self._u32(0x39D)

    def _texts(self, first: int, more: int) -> dict[str, str]:
        """One text per language: nine in the first table, three more in a version 2 header."""
        slots = [first + NAME_BYTES * i for i in range(FIRST_LANGUAGES)]
        if self.metadata_version == 2:
            slots += [more + NAME_BYTES * i for i in range(3)]
        found = {}
        for number, at in enumerate(slots, 1):
            text = _wide(self.raw[at : at + NAME_BYTES])
            if text:
                found[LANGUAGES.get(number, f"language-{number}")] = text
        return found

    def display_names(self) -> dict[str, str]:
        return self._texts(NAMES, THUMBNAIL + THUMBNAIL_ROOM[2])

    def descriptions(self) -> dict[str, str]:
        return self._texts(DESCRIPTIONS, TITLE_THUMBNAIL + THUMBNAIL_ROOM[2])

    def _image(self, size_at: int, at: int) -> bytes:
        room = THUMBNAIL_ROOM.get(self.metadata_version, THUMBNAIL_ROOM[2])
        image = self.raw[at : at + min(self._u32(size_at), room)]
        return image if image[:8] == PNG else b""

    @property
    def thumbnail(self) -> bytes:
        """The content's picture (PNG), or nothing."""
        return self._image(0x1712, THUMBNAIL)

    @property
    def title_thumbnail(self) -> bytes:
        """The title's picture (PNG), or nothing."""
        return self._image(0x1716, TITLE_THUMBNAIL)

    def signature(self) -> dict:
        found: dict = {"signed_by": SIGNERS[self.magic], "verified": False}
        if self.magic == b"CON ":
            found["console_id"] = self.raw[6:11].hex()
            found["console_part_number"] = decoded(self.raw[0x0B:0x1F].rstrip(b"\0"), "latin-1")
            found["console_type"] = {1: "devkit", 2: "retail"}.get(self.raw[0x1F], self.raw[0x1F])
            found["certificate_date"] = decoded(self.raw[0x20:0x28].rstrip(b"\0"), "latin-1")
        return found

    def licenses(self) -> list[dict]:
        rows = (struct.unpack_from(">QII", self.raw, 0x22C + 16 * i) for i in range(16))
        return [
            {"id": f"{owner:016X}", "bits": hex(bits), "flags": hex(flags)}
            for owner, bits, flags in rows
            if owner or bits or flags
        ]

    def describe(self) -> dict:
        """What `info` prints: ids in hex as the console's folders name them."""
        size, media, version, base = struct.unpack_from(">QIII", self.raw, 0x34C)
        platform, executable, disc, discs = self.raw[0x364:0x368]
        return {
            "signature": self.signature(),
            "content_type": f"{self.content_type:08X}",
            "content_type_name": CONTENT_TYPES.get(self.content_type, "unknown"),
            "title_id": self.title_id,
            "title_name": _wide(self.raw[0x1691:0x1711]),
            "publisher": _wide(self.raw[0x1611:0x1691]),
            "display_name": self.display_names(),
            "description": self.descriptions(),
            "media_id": f"{media:08X}",
            "version": hex(version),
            "base_version": hex(base),
            "platform": platform,
            "executable_type": executable,
            "disc": disc,
            "disc_count": discs,
            "save_game_id": f"{self._u32(0x368):08X}",
            "console_id": self.raw[0x36C:0x371].hex(),
            "profile_id": self.raw[0x371:0x379].hex(),
            "device_id": self.raw[0x3FD:0x411].hex(),
            "metadata_version": self.metadata_version,
            "header_size": hex(self.header_size),
            "content_size": size,
            "transfer_flags": hex(self.raw[0x1711]),
            "licenses": self.licenses(),
            "thumbnail_bytes": len(self.thumbnail),
            "title_thumbnail_bytes": len(self.title_thumbnail),
        }


def is_package(path: Path) -> bool:
    """A file that starts as a package does. Its own bytes say so, never its name."""
    try:
        with path.open("rb") as f:
            return f.read(4) in SIGNERS
    except OSError:
        return False


def read_header(path: Path) -> Header:
    with path.open("rb") as f:
        raw = f.read(HEADER_END)
    if raw[:4] not in SIGNERS:
        raise XContentError(f"{path.name}: not a content package (no CON, LIVE or PIRS magic)")
    if len(raw) < HEADER_END:
        raise XContentError(f"{path.name}: {len(raw)} bytes, less than a package's header")
    return Header(raw)


class Package:
    """An open package: its header, and its volume's files. Implements containers.Container."""

    def __init__(self, header: Header, volume: containers.Container):
        self.header = header
        self.volume = volume
        self.format = volume.format

    def tree(self) -> Tree:
        return self.volume.tree()

    def read(self, entry: Entry) -> Iterator[bytes]:
        return self.volume.read(entry)

    def describe(self) -> dict:
        return {**self.header.describe(), **self.volume.describe()}

    def close(self) -> None:
        self.volume.close()


def open_package(path: Path) -> Package:
    """A package from its file, or a Games on Demand game from its folder (svod.locate)."""
    data_folder = None
    if path.is_dir():
        path, data_folder = svod.locate(path)
    header = read_header(path)
    if header.volume == "SVOD":
        data_folder = data_folder or path.with_name(path.name + ".data")
        return Package(header, svod.SvodVolume(data_folder, header.descriptor, header.data_files))
    start = (header.header_size + stfs.BLOCK - 1) // stfs.BLOCK * stfs.BLOCK
    return Package(header, stfs.StfsVolume(path, start, header.descriptor))


def member(path: Path, suffix: str, prefer: str = "") -> bytes:
    """The file's own bytes; of a package (or a Games on Demand folder), the bytes of the file in
    it whose name ends with `suffix`: the one named `prefer`, else the only one."""
    if not path.is_dir() and not is_package(path):
        return path.read_bytes()
    package = open_package(path)
    try:
        files = [e for e in package.tree().entries if not e.is_dir]
        hits = [e for e in files if e.path.lower().endswith(suffix)]
        named = [e for e in hits if e.path.lower().rsplit("/", 1)[-1] == prefer.lower()]
        if len(named) == 1 or len(hits) == 1:
            return b"".join(package.read((named or hits)[0]))
        found = ", ".join(printable(e.path) for e in hits) or "none"
        raise XContentError(
            f"{path.name}: {len(hits)} {suffix} files in the package ({found});"
            " extract the one meant with `rea-suite xbox360 package extract`"
        )
    finally:
        package.close()
