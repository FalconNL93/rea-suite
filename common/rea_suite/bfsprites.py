"""Sprites of Bullfrog's DOS games (Theme Park, Theme Hospital, Syndicate, Dungeon Keeper): a
table (`.TAB`) and the pixels it points at (`.DAT`), with the colors in a palette file.

  entries(tab) -> [Entry]                         offset, width and height per sprite
  decode(dat, entry, encoding) -> Sprite          palette indexes and which pixels are see-through
  palette(data) -> [(r, g, b)] * 256              a 768-byte palette, 6-bit VGA values scaled
  rgba(sprite, colors) -> bytes                   for gxtexture.png()
  sheet(sprites, colors) -> (width, height, rgba) every sprite in one picture

A table entry is 6 bytes: the offset in the `.DAT` (32 bits, little-endian), the width and the
height (one byte each). The pixels have one of three encodings; the file does not say which:

  rle      rows of runs. A byte n from 1 to 127: n pixels follow. A byte above 127: 256 - n
           pixels to leave see-through. 0: the row ends. Theme Park, Dungeon Keeper and the
           simple files of Theme Hospital. Checked on Theme Park's files.
  complex  Theme Hospital's other files: 0 ends the row; 1 to 63 pixels follow; 0x80 + n leaves
           n pixels see-through; 0x40 to 0x7F and 0xC0 to 0xFE repeat the next byte n - 60 and
           n - 124 times; 0xFF takes a count byte, then the byte to repeat. A run may go on in
           the next row. Not checked on a real file.
  planar   Syndicate (1993): each row is blocks of 8 pixels, 5 bytes a block: one bit per pixel
           for see-through, then four bit planes of the color, lowest first. 16 colors. Not
           checked on a real file.

Facts from CorsixTH's sprite reader (MIT) and libsyndicate's documentation. A packed file (RNC)
is unpacked by the caller (rnc.load).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

ENTRY_SIZE = 6
ENCODINGS = ("rle", "complex", "planar")
SHEET_WIDTH = 640  # pixels; a sheet starts a new row of sprites past this


class SpriteError(ValueError):
    """The files are not a sprite table and its data."""


@dataclass(frozen=True)
class Entry:
    index: int
    offset: int
    width: int
    height: int


@dataclass(frozen=True)
class Sprite:
    entry: Entry
    pixels: bytes  # width * height palette indexes
    opaque: bytes  # width * height: 1 where the sprite has a pixel
    truncated: bool  # the data ended, or a row was longer than the sprite


def entries(tab: bytes) -> list[Entry]:
    if not tab or len(tab) % ENTRY_SIZE:
        raise SpriteError(f"a sprite table is 6 bytes per sprite; this file has {len(tab)} bytes")
    rows = struct.iter_unpack("<IBB", tab)
    return [Entry(index, *row) for index, row in enumerate(rows)]


class _Canvas:
    """The sprite's pixels with a cursor that goes on in the next row, as the games' own."""

    def __init__(self, entry: Entry) -> None:
        self.width, self.size = entry.width, entry.width * entry.height
        self.pixels, self.opaque = bytearray(self.size), bytearray(self.size)
        self.at, self.clipped, self.row_ended = 0, False, True

    def _room(self, count: int) -> int:
        self.clipped |= count > self.size - self.at
        self.row_ended = self.row_ended and not count
        return min(count, self.size - self.at)

    def put(self, values: bytes) -> None:
        count = self._room(len(values))
        self.pixels[self.at : self.at + count] = values[:count]
        self.opaque[self.at : self.at + count] = b"\x01" * count
        self.at += count

    def skip(self, count: int) -> None:
        self.at += self._room(count)

    def end_row(self) -> None:
        """Go to the next row; a row that the pixels filled exactly has ended already."""
        if self.at % self.width or self.row_ended:
            self.at = min(self.size, (self.at // self.width + 1) * self.width)
        self.row_ended = True


def _runs(data: bytes, at: int, canvas: _Canvas, complex_runs: bool) -> bool:
    """The rle and complex encodings; false when the data ends before the sprite does."""
    while canvas.at < canvas.size:
        if at >= len(data):
            return False
        code, at = data[at], at + 1
        if code == 0:
            canvas.end_row()
        elif code < (0x40 if complex_runs else 0x80):
            canvas.put(data[at : at + code])
            at += code
        elif not complex_runs:
            canvas.skip(0x100 - code)
        elif code & 0xC0 == 0x80:
            canvas.skip(code - 0x80)
        else:
            count, at = (data[at], at + 1) if code == 0xFF and at < len(data) else (code - 60 - (code & 0x80) // 2, at)  # fmt: skip
            if at >= len(data):
                return False
            canvas.put(bytes([data[at]]) * count)
            at += 1
    return True


def _planar(data: bytes, at: int, canvas: _Canvas, entry: Entry) -> bool:
    blocks = (entry.width + 7) // 8
    for _row in range(entry.height):
        row = data[at : at + blocks * 5]
        if len(row) < blocks * 5:
            return False
        at += blocks * 5
        for x in range(entry.width):
            block, bit = row[x // 8 * 5 : x // 8 * 5 + 5], 7 - x % 8
            if block[0] >> bit & 1:
                canvas.skip(1)
            else:
                canvas.put(bytes([sum((block[plane + 1] >> bit & 1) << plane for plane in range(4))]))  # fmt: skip
    return True


def decode(dat: bytes, entry: Entry, encoding: str = "rle") -> Sprite:
    if encoding not in ENCODINGS:
        raise SpriteError(f"unknown encoding {encoding}: {', '.join(ENCODINGS)}")
    if entry.offset > len(dat):
        raise SpriteError(f"sprite {entry.index} starts at {entry.offset:#x}, past the data ({len(dat):,} bytes): not this table's data file")  # fmt: skip
    canvas = _Canvas(entry)
    if not canvas.size:
        return Sprite(entry, b"", b"", False)
    if encoding == "planar":
        whole = _planar(dat, entry.offset, canvas, entry)
    else:
        whole = _runs(dat, entry.offset, canvas, encoding == "complex")
    return Sprite(entry, bytes(canvas.pixels), bytes(canvas.opaque), canvas.clipped or not whole)


def palette(data: bytes | None) -> list[tuple[int, int, int]]:
    """256 colors from a palette file: three bytes a color, VGA's 6-bit values (0 to 63) scaled
    to 8 bits. A file with a value above 63 holds 8-bit values. No file gives shades of gray."""
    if data is None:
        return [(value, value, value) for value in range(256)]
    if len(data) != 768:
        raise SpriteError(f"a palette file is 768 bytes (256 colors); this one has {len(data)}")
    if max(data) < 64:
        data = bytes(value << 2 | value >> 4 for value in data)
    return [tuple(data[at : at + 3]) for at in range(0, 768, 3)]


def rgba(sprite: Sprite, colors: list[tuple[int, int, int]]) -> bytes:
    out = bytearray()
    for index, opaque in zip(sprite.pixels, sprite.opaque, strict=True):
        out += bytes((*colors[index], 255)) if opaque else b"\0\0\0\0"
    return bytes(out)


def sheet(sprites: list[Sprite], colors: list[tuple[int, int, int]]) -> tuple[int, int, bytes]:
    """Every sprite in one picture, in the table's order, a pixel apart, rows as high as their
    highest sprite."""
    places, x, y, row_height = [], 0, 0, 0
    for sprite in sprites:
        width, height = sprite.entry.width, sprite.entry.height
        if x and x + width > SHEET_WIDTH:
            x, y, row_height = 0, y + row_height + 1, 0
        places.append((x, y))
        x, row_height = x + width + 1, max(row_height, height)
    sheet_width = max((px + s.entry.width for (px, _), s in zip(places, sprites, strict=True)), default=0) or 1  # fmt: skip
    sheet_height = (y + row_height) or 1
    out = bytearray(sheet_width * sheet_height * 4)
    for (px, py), sprite in zip(places, sprites, strict=True):
        pixels, width = rgba(sprite, colors), sprite.entry.width
        for row in range(sprite.entry.height):
            start = ((py + row) * sheet_width + px) * 4
            out[start : start + width * 4] = pixels[row * width * 4 : (row + 1) * width * 4]
    return sheet_width, sheet_height, bytes(out)
