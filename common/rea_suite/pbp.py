"""A PS1 game as a PSP EBOOT (.pbp, made by popstation or PSXPackager), read in Python: its discs
written back as CD images.

The layout (PSXPackager's reader, MIT; popstation's): a PBP starts with "\\0PBP", a version and
eight little-endian offsets, the last of them DATA.PSAR's. The PSAR of a one-disc game starts
with "PSISOIMG0000"; a game of several discs has "PSTITLEIMG000000" and, at 0x200, up to five
offsets of such discs. In a disc, from its start:

  0x400      the disc id, as "_SLUS_01234"
  0x800      the table of contents, 10 bytes an entry, numbers in BCD: points A0 (first track),
             A1 (last track), A2 (the lead-out's minute, second, frame in bytes 7 to 9), then a
             track each (byte 0: 0x41 data, 0x01 audio; byte 2: its number; bytes 3 to 5: start)
  0x4000     the block index, 32 bytes an entry: offset and length (32 bits each), the rest unused
  0x100000   the blocks: 0x9300 bytes of the image each (16 sectors of 2352), raw deflate
             unless the length is 0x9300 (stored)

A PlayStation Store EBOOT encrypts the index and the blocks. That is copy protection, which the
suite leaves alone: such a file is named and refused. An EBOOT may also keep its audio tracks
as ATRAC3 instead of CD audio; then only the data track is written, and the notes say so.
"""

from __future__ import annotations

import struct
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

MAGIC = b"\x00PBP"
SINGLE, MULTI = b"PSISOIMG0000", b"PSTITLEIMG000000"
ID_AT, TOC_AT, INDEX_AT, DATA_AT = 0x400, 0x800, 0x4000, 0x100000
SECTOR = 2352
BLOCK = 16 * SECTOR
MAX_BLOCKS = (DATA_AT - INDEX_AT) // 32
MAX_DISCS = 5
PREGAP = 150  # the lead-out's time counts the two seconds before the first sector


class PbpError(ValueError):
    """Not a PS1 EBOOT, a damaged one, or an encrypted one."""


def is_pbp(head: bytes) -> bool:
    return head[:4] == MAGIC


def _bcd(byte: int) -> int:
    return (byte >> 4) * 10 + (byte & 15)


def _frames(minute: int, second: int, frame: int) -> int:
    return (_bcd(minute) * 60 + _bcd(second)) * 75 + _bcd(frame)


@dataclass
class Disc:
    number: int
    offset: int  # where the disc starts in the file
    disc_id: str
    tracks: list[dict]  # number, audio (bool), start (sector)
    lead_out: int | None  # the disc's length in sectors, by its table of contents
    index: list[tuple[int, int]]  # each block's offset from the data and its length

    @property
    def stored(self) -> int:
        return len(self.index) * BLOCK


def _toc(raw: bytes) -> tuple[list[dict], int | None]:
    rows = [raw[at : at + 10] for at in range(0, len(raw), 10)]
    if len(rows) < 3 or [row[2] for row in rows[:3]] != [0xA0, 0xA1, 0xA2]:
        return [], None
    first, last = _bcd(rows[0][7]), _bcd(rows[1][7])
    lead_out = _frames(*rows[2][7:10]) - PREGAP
    tracks = []
    for row in rows[3 : 3 + max(0, last - first + 1)]:
        tracks.append(
            {"track": _bcd(row[2]), "audio": not row[0] & 0x40, "start": _frames(*row[3:6])}
        )
    return tracks, lead_out if lead_out > 0 else None


def _index(raw: bytes, room: int) -> list[tuple[int, int]]:
    """The blocks, in order and one after another: anything else is not a plain index."""
    found, expected = [], 0
    for at in range(0, len(raw), 32):
        offset, length = struct.unpack_from("<II", raw, at)
        if not offset and not length:
            break
        if offset != expected or not 0 < length <= BLOCK or offset + length > room:
            raise PbpError(
                "the block index does not read (a PlayStation Store EBOOT is encrypted,"
                " which the suite leaves alone)"
            )
        found.append((offset, length))
        expected = offset + length
    if not found:
        raise PbpError("the block index is empty")
    return found


def _disc(f: BinaryIO, size: int, offset: int, number: int) -> Disc:
    if offset + DATA_AT > size:
        raise PbpError(f"disc {number} lies past the end of the file")
    f.seek(offset)
    if f.read(12) != SINGLE:
        raise PbpError(f"disc {number} does not start with PSISOIMG0000")
    f.seek(offset + ID_AT)
    disc_id = f.read(11).rstrip(b"\0").decode("latin-1").strip("_").replace("_", "-")
    f.seek(offset + TOC_AT)
    tracks, lead_out = _toc(f.read(10 * 102))
    f.seek(offset + INDEX_AT)
    index = _index(f.read(MAX_BLOCKS * 32), size - offset - DATA_AT)
    return Disc(number, offset, disc_id, tracks, lead_out, index)


def discs(f: BinaryIO, size: int) -> list[Disc]:
    """Every disc of the EBOOT."""
    head = f.read(0x28)
    if len(head) < 0x28 or not is_pbp(head):
        raise PbpError("not a PBP (no PBP magic)")
    psar = struct.unpack_from("<I", head, 0x24)[0]
    f.seek(psar)
    magic = f.read(16)
    if magic[:12] == SINGLE:
        return [_disc(f, size, psar, 1)]
    if magic != MULTI:
        raise PbpError("the PBP holds no PS1 disc (a PSP program or another kind of EBOOT)")
    f.seek(psar + 0x200)
    offsets = [o for o in struct.unpack(f"<{MAX_DISCS}I", f.read(4 * MAX_DISCS)) if o]
    if not offsets:
        raise PbpError("the PBP names no discs")
    return [_disc(f, size, psar + o, n) for n, o in enumerate(offsets, 1)]


def image_size(disc: Disc, volume_sectors: int | None) -> tuple[int, bool]:
    """The bytes to write, and whether they hold the whole disc (the audio tracks too).

    The blocks hold the whole disc when they reach the lead-out. Otherwise the audio is kept
    another way and the data track ends where its ISO 9660 volume does."""
    if disc.lead_out and disc.stored >= disc.lead_out * SECTOR:
        return disc.lead_out * SECTOR, True
    if volume_sectors and volume_sectors * SECTOR <= disc.stored:
        return volume_sectors * SECTOR, False
    return disc.stored, False


def blocks(f: BinaryIO, disc: Disc) -> Iterator[bytes]:
    for number, (offset, length) in enumerate(disc.index):
        f.seek(disc.offset + DATA_AT + offset)
        packed = f.read(length)
        try:
            data = packed if length == BLOCK else zlib.decompressobj(-15).decompress(packed, BLOCK)
        except zlib.error as exc:
            raise PbpError(f"disc {disc.number}, block {number}: {exc}") from None
        if len(data) != BLOCK:
            raise PbpError(f"disc {disc.number}, block {number} is {len(data)} bytes, not {BLOCK}")
        yield data


def volume_sectors(f: BinaryIO, disc: Disc) -> int | None:
    """The size of the data track's ISO 9660 volume: sector 16, in a raw Mode 2 sector."""
    if len(disc.index) < 2:
        return None
    second = next(b for n, b in enumerate(blocks(f, disc)) if n == 1)
    if second[24 + 1 : 24 + 6] != b"CD001":
        return None
    return struct.unpack_from("<I", second, 24 + 80)[0]


def write(f: BinaryIO, disc: Disc, target: BinaryIO) -> tuple[int, bool]:
    """Writes the disc's image; returns its size and whether the audio tracks are in it."""
    size, whole = image_size(disc, volume_sectors(f, disc))
    left = size
    for data in blocks(f, disc):
        if left <= 0:
            break
        target.write(data[:left])
        left -= min(left, len(data))
    return size, whole


def cue(disc: Disc, image_name: str, whole: bool) -> str:
    """The sheet for the written image. A PS1 data track is Mode 2."""
    lines = [f'FILE "{image_name}" BINARY']
    tracks = disc.tracks or [{"track": 1, "audio": False, "start": 0}]
    for row in tracks if whole else tracks[:1]:
        kind = "AUDIO" if row["audio"] else "MODE2/2352"
        start = row["start"]
        stamp = f"{start // 75 // 60:02d}:{start // 75 % 60:02d}:{start % 75:02d}"
        lines += [f"  TRACK {row['track']:02d} {kind}", f"    INDEX 01 {stamp}"]
    return "\n".join(lines) + "\n"


def read(path: Path) -> list[Disc]:
    with path.open("rb") as f:
        return discs(f, path.stat().st_size)
