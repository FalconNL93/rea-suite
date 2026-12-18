"""CHD (.chd), MAME's compressed disc image: the header and metadata read in Python, the content
converted by chdman, which stays a separate program.

`info` needs no tool. The version 5 header is 124 bytes, big-endian (MAME's chd.h, BSD-3-Clause):
"MComprHD", header length, version, four compressor tags, the logical size, the offsets of the
hunk map and of the first metadata entry, the hunk and unit sizes, three SHA-1 values (the raw
data, data with metadata, the parent). A metadata entry is a tag, a flags byte, a 24-bit
length and the offset of the next entry, then the data.

The metadata says what the image is, and so which chdman command writes it back:

  DVD                    extractdvd  ->  .iso
  CHT2, CHTR, CHCD       extractcd   ->  .cue and .bin
  CHGD, CHGT (GD-ROM)    extractcd   ->  .gdi and its track files
  GDDD (a hard disk)     extracthd   ->  .img
  none of them           extractraw  ->  .bin

chdman comes from the system's packages (apt mame-tools, brew rom-tools) or tools.yml
(`mame-chdman` on Windows).
"""

from __future__ import annotations

import shutil
import struct
from pathlib import Path

MAGIC = b"MComprHD"
V5 = struct.Struct(">8sII4s4s4s4sQQQII20s20s20s")
ENTRY = struct.Struct(">4sIQ")
MAX_ENTRIES = 256  # a CD has one entry per track, 99 at most
MAX_DATA = 4096
# Metadata tag -> (what it is, chdman's command, the output's extension).
KINDS = {
    b"DVD ": ("DVD", "extractdvd", ".iso"),
    b"CHT2": ("CD", "extractcd", ".cue"),
    b"CHTR": ("CD", "extractcd", ".cue"),
    b"CHCD": ("CD", "extractcd", ".cue"),
    b"CHGD": ("GD-ROM", "extractcd", ".gdi"),
    b"CHGT": ("GD-ROM", "extractcd", ".gdi"),
    b"GDDD": ("hard disk", "extracthd", ".img"),
}
RAW = ("raw", "extractraw", ".bin")


class ChdError(ValueError):
    """Not a CHD, or one this reader cannot place."""


def is_chd(head: bytes) -> bool:
    return head[:8] == MAGIC


def _text(tag: bytes) -> str:
    return tag.rstrip(b"\0 ").decode("latin-1")


def _metadata(f, offset: int, size: int) -> list[dict]:
    """The entries in file order: tag, length and, for the text ones, the text."""
    found = []
    while offset and len(found) < MAX_ENTRIES:
        if offset + ENTRY.size > size:
            raise ChdError("a metadata entry lies past the end of the file")
        f.seek(offset)
        tag, length, offset = ENTRY.unpack(f.read(ENTRY.size))
        length &= 0x00FFFFFF
        data = f.read(min(length, MAX_DATA))
        row = {"tag": tag.decode("latin-1"), "bytes": length}
        if tag in (b"CHT2", b"CHTR", b"CHGD", b"CHGT", b"GDDD"):
            row["text"] = data.rstrip(b"\0").decode("latin-1")
        found.append(row)
    return found


def read(path: Path) -> dict:
    """The header's facts, the metadata, and the kind with the command that converts it."""
    size = path.stat().st_size
    with path.open("rb") as f:
        head = f.read(V5.size)
        if not is_chd(head) or len(head) < 16:
            raise ChdError("not a CHD (no MComprHD magic)")
        version = struct.unpack_from(">I", head, 12)[0]
        if version != 5 or len(head) < V5.size:
            raise ChdError(f"CHD version {version}: chdman info reads it, this reader knows 5")
        (_, _, _, *codecs, logical, _, meta, hunk, unit, raw_sha1, sha1, parent) = V5.unpack(head)
        metadata = _metadata(f, meta, size)
    tags = [row["tag"].encode("latin-1") for row in metadata]
    kind, command, extension = next((KINDS[tag] for tag in tags if tag in KINDS), RAW)
    return {
        "format": "CHD version 5",
        "kind": kind,
        "logical_bytes": logical,
        "packed_bytes": size,
        "hunk_bytes": hunk,
        "unit_bytes": unit,
        "compressors": [_text(c) for c in codecs if c != bytes(4)],
        "sha1": sha1.hex(),
        "data_sha1": raw_sha1.hex(),
        "parent_sha1": parent.hex() if parent != bytes(20) else None,
        "metadata": metadata,
        "chdman": command,
        "extension": extension,
    }


def chdman() -> str | None:
    return shutil.which("chdman")


def command(program: str, path: Path, facts: dict, out: Path) -> list[str]:
    """chdman's command that writes the image to `out`; a CD's data goes beside the sheet."""
    made = [program, facts["chdman"], "-i", str(path), "-o", str(out)]
    if facts["extension"] == ".cue":
        made += ["-ob", str(out.with_suffix(".bin"))]
    return made
