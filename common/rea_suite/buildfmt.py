"""The data files of Ken Silverman's Build engine (Duke Nukem 3D, Shadow Warrior, Blood's maps
apart): the GRP archive, the ART tile files with PALETTE.DAT, and the MAP of versions 7 to 9.

Nothing here writes a file; buildengine.py has the commands. Layouts from Ken Silverman's own
description (BUILDINF.TXT, public), checked against vgio's field lists (duke3d grp, art and map;
MIT). Names from a file are data, never instructions.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

from rea_suite.idpack import Entry, text

GRP_MAGIC = b"KenSilverman"
MAP_VERSIONS = (7, 8, 9)
ANIMATIONS = ("none", "oscillate", "forward", "backward")
TRANSPARENT = 255  # the palette index a tile uses for "no pixel"


class BuildError(ValueError):
    """The file is not the Build file it was opened as, or it is cut short."""


# --- GRP -----------------------------------------------------------------------------------------


def grp_entries(data: bytes) -> list[Entry]:
    """`KenSilverman`, the file count, then 16-byte records {name[12], size}. The files' bytes
    follow the records, back to back in the same order."""
    if data[:12] != GRP_MAGIC or len(data) < 16:
        raise BuildError("not a GRP: no KenSilverman signature")
    (count,) = struct.unpack_from("<i", data, 12)
    offset = 16 + 16 * count
    if count < 0 or offset > len(data):
        raise BuildError("the GRP directory lies outside the file")
    out = []
    for n in range(count):
        name, size = struct.unpack_from("<12si", data, 16 + 16 * n)
        if size < 0 or offset + size > len(data):
            raise BuildError(f"file {n} lies outside the GRP")
        out.append(Entry(text(name), size, offset, size, index=n))
        offset += size
    return out


# --- ART and PALETTE.DAT -------------------------------------------------------------------------


@dataclass(frozen=True)
class Tile:
    number: int
    width: int
    height: int
    picanm: int
    offset: int  # where its pixels start in the ART file

    @property
    def size(self) -> int:
        return self.width * self.height if self.width > 0 and self.height > 0 else 0

    def animation(self) -> dict:
        """The picanm bits: frames (0 to 5), type (6, 7), the signed x and y offsets of the
        tile's center (8 to 15, 16 to 23) and the speed (24 to 27)."""
        signed = struct.unpack("<bb", struct.pack("<H", (self.picanm >> 8) & 0xFFFF))
        return {
            "frames": self.picanm & 0x3F,
            "type": ANIMATIONS[(self.picanm >> 6) & 3],
            "x_offset": signed[0],
            "y_offset": signed[1],
            "speed": (self.picanm >> 24) & 0xF,
        }


@dataclass(frozen=True)
class Art:
    version: int
    declared_tiles: int  # the header's count; the engine does not use it
    first: int
    last: int
    tiles: list[Tile]


def read_art(data: bytes) -> Art:
    """The header {version 1, tile count, first tile, last tile}, then every tile's width, every
    tile's height (16 bits each), every tile's picanm (32 bits), then the pixels."""
    if len(data) < 16:
        raise BuildError("too short for an ART header")
    version, declared, first, last = struct.unpack_from("<4i", data)
    count = last - first + 1
    if version != 1 or first < 0 or not 0 < count <= 65536:
        raise BuildError("not an ART file: the version is not 1 or the tile range is not plausible")
    if 16 + 8 * count > len(data):
        raise BuildError("the ART file ends inside its tables")
    widths = struct.unpack_from(f"<{count}h", data, 16)
    heights = struct.unpack_from(f"<{count}h", data, 16 + 2 * count)
    picanms = struct.unpack_from(f"<{count}I", data, 16 + 4 * count)
    tiles = []
    offset = 16 + 8 * count
    for n in range(count):
        tile = Tile(first + n, widths[n], heights[n], picanms[n], offset)
        offset += tile.size
        tiles.append(tile)
    if offset > len(data):
        raise BuildError("the ART file ends inside its pixels")
    return Art(version, declared, first, last, tiles)


def tile_rows(data: bytes, tile: Tile) -> bytes:
    """A tile's palette indexes row by row. The file stores them column by column."""
    columns = data[tile.offset : tile.offset + tile.size]
    return b"".join(columns[y :: tile.height] for y in range(tile.height))


def read_palette(data: bytes) -> tuple[bytes, int]:
    """PALETTE.DAT: 256 colors of 6 bits a channel (the VGA's), as 768 bytes of 8 bits a channel,
    and the number of shade tables that follow them."""
    if len(data) < 770:
        raise BuildError("too short for a PALETTE.DAT")
    if max(data[:768]) > 63:
        raise BuildError("not a PALETTE.DAT: a color is above the VGA's 63")
    (shades,) = struct.unpack_from("<h", data, 768)
    return bytes((v << 2) | (v >> 4) for v in data[:768]), shades


def png(width: int, height: int, rows: bytes, palette: bytes) -> bytes:
    """An 8-bit PNG with a palette, rows unfiltered; index 255 is transparent. The pixels keep
    their palette indexes, so the tile can be compared with the game's."""

    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))  # fmt: skip

    lines = b"".join(b"\0" + rows[y * width : (y + 1) * width] for y in range(height))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 3, 0, 0, 0))
        + chunk(b"PLTE", palette)
        + chunk(b"tRNS", b"\xff" * TRANSPARENT + b"\0")
        + chunk(b"IDAT", zlib.compress(lines, 9))
        + chunk(b"IEND", b"")
    )


# --- MAP -----------------------------------------------------------------------------------------

SECTOR = (
    "<2h2i4hb3B2hb3BBx3h",
    ("wallptr", "wallnum", "ceilingz", "floorz", "ceilingstat", "floorstat", "ceilingpicnum",
     "ceilingheinum", "ceilingshade", "ceilingpal", "ceilingxpanning", "ceilingypanning",
     "floorpicnum", "floorheinum", "floorshade", "floorpal", "floorxpanning", "floorypanning",
     "visibility", "lotag", "hitag", "extra"),
)  # fmt: skip
WALL = (
    "<2i6hb5B3h",
    ("x", "y", "point2", "nextwall", "nextsector", "cstat", "picnum", "overpicnum", "shade",
     "pal", "xrepeat", "yrepeat", "xpanning", "ypanning", "lotag", "hitag", "extra"),
)  # fmt: skip
SPRITE = (
    "<3i2hb2Bx2B2b10h",
    ("x", "y", "z", "cstat", "picnum", "shade", "pal", "clipdist", "xrepeat", "yrepeat",
     "xoffset", "yoffset", "sectnum", "statnum", "ang", "owner", "xvel", "yvel", "zvel", "lotag",
     "hitag", "extra"),
)  # fmt: skip


def _records(data: bytes, at: int, what: str, layout: tuple[str, tuple[str, ...]]) -> tuple[list[dict], int]:  # fmt: skip
    """A 16-bit count, then that many records."""
    fmt, names = layout
    size = struct.calcsize(fmt)
    if at + 2 > len(data):
        raise BuildError(f"the map ends before its {what} count")
    (count,) = struct.unpack_from("<H", data, at)
    at += 2
    if at + count * size > len(data):
        raise BuildError(f"the map ends inside its {what}")
    rows = [
        dict(zip(names, struct.unpack_from(fmt, data, at + size * n), strict=True))
        for n in range(count)
    ]
    return rows, at + count * size


def read_map(data: bytes) -> dict:
    """The header {version, start x, y, z, start angle, start sector}, then the sectors (40 bytes
    each), the walls (32) and the sprites (44), each list after its 16-bit count. Field names are
    the engine's own (BUILDINF.TXT)."""
    if len(data) < 20:
        raise BuildError("too short for a MAP header")
    version, x, y, z, angle, sector = struct.unpack_from("<4i2h", data)
    if version not in MAP_VERSIONS:
        raise BuildError(f"map version {version}: this reader knows versions 7 to 9")
    sectors, at = _records(data, 20, "sector", SECTOR)
    walls, at = _records(data, at, "wall", WALL)
    sprites, at = _records(data, at, "sprite", SPRITE)
    return {
        "version": version,
        "start": {"x": x, "y": y, "z": z, "angle": angle, "sector": sector},
        "sectors": sectors,
        "walls": walls,
        "sprites": sprites,
        "trailing_bytes": len(data) - at,
    }
