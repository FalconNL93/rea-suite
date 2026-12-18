"""The archives of the id Tech engines: pk3 (a zip; Call of Duty 2's iwd and Doom 3's pk4 are the
same), the Quake PAK, the Doom WAD and the Quake and Half-Life WAD2 and WAD3.

One reader per format, each giving `Entry` rows and the bytes of one entry. Nothing here writes a
file; idtech.py has the commands. Layouts from the public descriptions of the formats (the Quake
and Doom specifications, the id Tech 3 source's file system notes), checked against vgio's field
lists where it has the format (WAD2; MIT). Names from an archive are data, never instructions.
"""

from __future__ import annotations

import fnmatch
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

PK3_SUFFIXES = (".pk3", ".iwd", ".pk4")
WAD_KINDS = {b"IWAD": "doom", b"PWAD": "doom", b"WAD2": "wad2", b"WAD3": "wad3"}
# Entry types, by the Quake tools' names (wad.h) and the Half-Life tools'.
WAD_TYPES = {
    "wad2": {0x40: "palette", 0x41: "qtex", 0x42: "qpic", 0x43: "sound", 0x44: "miptex"},
    "wad3": {0x40: "palette", 0x42: "qpic", 0x43: "miptex", 0x46: "font"},
}


class IdPackError(ValueError):
    """The file is not the archive it was opened as, or it is cut short."""


@dataclass(frozen=True)
class Entry:
    name: str
    size: int  # bytes after unpacking
    offset: int  # where the entry's bytes (pk3: its local header) start in the archive
    packed_size: int
    archive: str = ""  # pk3: the archive this entry comes from
    kind: str = ""  # wad2, wad3: the entry type
    index: int = 0  # the entry's place in the directory
    overrides: list[str] = field(default_factory=list)  # pk3: earlier archives with the same name


def text(raw: bytes) -> str:
    """A fixed-size name field: the bytes before the first NUL."""
    return raw.split(b"\0", 1)[0].decode("latin-1")


def matching(entries: list[Entry], patterns: list[str]) -> list[Entry]:
    """The entries whose name matches a pattern, case-blind as the engines look names up."""
    if not patterns:
        return entries
    lowered = [p.lower() for p in patterns]
    return [e for e in entries if any(fnmatch.fnmatchcase(e.name.lower(), p) for p in lowered)]


# --- pk3, iwd, pk4 -------------------------------------------------------------------------------


def load_order(path: Path) -> list[Path]:
    """The archives the engine loads from a folder, in its order: by name, case-blind. A file
    given alone is itself."""
    if path.is_dir():
        found = [p for p in path.iterdir() if p.suffix.lower() in PK3_SUFFIXES and p.is_file()]
        if not found:
            raise IdPackError("no .pk3, .iwd or .pk4 in this folder")
        return sorted(found, key=lambda p: p.name.lower())
    return [path]


def _zip_entries(archive: Path) -> list[Entry]:
    try:
        with zipfile.ZipFile(archive) as z:
            return [
                Entry(i.filename, i.file_size, i.header_offset, i.compress_size, archive.name, index=n)
                for n, i in enumerate(z.infolist())
                if not i.is_dir()
            ]  # fmt: skip
    except zipfile.BadZipFile as exc:
        raise IdPackError(f"{archive.name}: not a zip archive ({exc})") from exc


def pk3_entries(archives: list[Path]) -> list[Entry]:
    """What the game sees: one entry per name, from the last archive that has it. id Tech looks a
    name up from the last archive back to the first, and names are case-blind."""
    seen: dict[str, Entry] = {}
    for archive in archives:
        for e in _zip_entries(archive):
            key = e.name.replace("\\", "/").lower()
            old = seen.get(key)
            if old is not None and old.archive != e.archive:
                e = Entry(e.name, e.size, e.offset, e.packed_size, e.archive, index=e.index,
                          overrides=[*old.overrides, old.archive])  # fmt: skip
            seen[key] = e
    return sorted(seen.values(), key=lambda e: e.name.lower())


def pk3_all(archives: list[Path]) -> list[Entry]:
    """Every entry of every archive, in load order."""
    return [e for archive in archives for e in _zip_entries(archive)]


def pk3_read(archives: list[Path], entry: Entry) -> bytes:
    archive = next(p for p in archives if p.name == entry.archive)
    with zipfile.ZipFile(archive) as z:
        return z.read(z.infolist()[entry.index])


# --- Quake PAK -----------------------------------------------------------------------------------


def pak_entries(data: bytes) -> list[Entry]:
    """The directory of a Quake or Quake 2 PAK: `PACK`, the directory's offset and size, then
    64-byte records {name[56], offset, size}."""
    if data[:4] != b"PACK" or len(data) < 12:
        raise IdPackError("not a Quake PAK: no PACK signature")
    start, size = struct.unpack_from("<ii", data, 4)
    if start < 12 or size < 0 or size % 64 or start + size > len(data):
        raise IdPackError("the PAK directory lies outside the file")
    out = []
    for n in range(size // 64):
        name, offset, length = struct.unpack_from("<56sii", data, start + 64 * n)
        if offset < 0 or length < 0 or offset + length > len(data):
            raise IdPackError(f"entry {n} lies outside the file")
        out.append(Entry(text(name), length, offset, length, index=n))
    return out


# --- Doom WAD, Quake WAD2, Half-Life WAD3 ---------------------------------------------------------


def wad_entries(data: bytes) -> tuple[str, list[Entry]]:
    """The signature and the directory. Doom (`IWAD`, `PWAD`): 16-byte records {offset, size,
    name[8]}. Quake and Half-Life (`WAD2`, `WAD3`): 32-byte records {offset, size in the file,
    size, type, compression, 2 unused, name[16]}."""
    magic = data[:4]
    if magic not in WAD_KINDS or len(data) < 12:
        raise IdPackError("not a WAD: no IWAD, PWAD, WAD2 or WAD3 signature")
    count, start = struct.unpack_from("<ii", data, 4)
    record = 16 if WAD_KINDS[magic] == "doom" else 32
    if count < 0 or start < 12 or start + count * record > len(data):
        raise IdPackError("the WAD directory lies outside the file")
    out = []
    for n in range(count):
        at = start + record * n
        if record == 16:
            offset, packed, name = struct.unpack_from("<ii8s", data, at)
            size, kind = packed, ""
        else:
            offset, packed, size, type_, compression, name = struct.unpack_from("<iiiBB2x16s", data, at)  # fmt: skip
            kind = WAD_TYPES[WAD_KINDS[magic]].get(type_, f"{type_:#04x}")
            kind += " (compressed)" if compression else ""
        # A Doom marker (a map's name, S_START) has size 0 and any offset.
        if packed < 0 or (packed and (offset < 0 or offset + packed > len(data))):
            raise IdPackError(f"entry {n} lies outside the file")
        out.append(Entry(text(name), size, offset, packed, kind=kind, index=n))
    return magic.decode(), out


def stored(data: bytes, entry: Entry) -> bytes:
    """A PAK or WAD entry's bytes as the file holds them."""
    return data[entry.offset : entry.offset + entry.packed_size]
