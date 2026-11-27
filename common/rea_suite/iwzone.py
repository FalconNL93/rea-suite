"""Xbox 360 fast files of Infinity Ward's engine (.ff zones): the header, the zone's string table, the
asset list, and the assets that can be read without the game's whole loader: rawfiles (text: scripts,
configs, rumble graphs) and images (2D textures, decoded through `xenos`). The menus are `iwmenus`.

  open_zone(path) -> Zone                 a compressed .ff (zlib from byte 20) or an unpacked zone
  Zone.rawfiles() -> [Rawfile]            name, offset, bytes
  Zone.images() -> [Image]                name, offset, fetch constant, pixel bytes

A zone streams its assets depth first: a struct, then the data its pointers lead to, in field order.
A `char*` is a 1-based index into the string table (0 is null); -1 means "follows here"; a value
with a block number in its top bits points into data loaded before. What differs between games
(header, asset type numbers, record layouts) is a `Layout`; `LAYOUTS` holds the ones checked.
Checked on Call of Duty 2 (title 415607D1, 2005): every rawfile of its code, common, ui and sound
zones, and images decoded to the same pixels as the PC release's own textures.
"""

from __future__ import annotations

import re
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path

from rea_suite import xenos

INLINE = 0xFFFFFFFF


@dataclass(frozen=True)
class Layout:
    """One game's zone format. Offsets are relative to the field named."""

    name: str
    title: str
    version: int  # the .ff header's first word
    compressed_at: int  # where the zlib stream starts in a .ff
    rawfile_type: int  # asset type number
    # Image records: a GfxImage-like struct ending in its name's string index; offsets from
    # that name field. Its pixels follow the name; a trailer after the pixels holds the
    # texture fetch constant.
    image_width: int = -0x10  # u16 width, u16 height
    image_size: int = -0x14  # u32 bytes of pixels
    image_texture: int = -0x1C  # -1: the texture header is inline
    image_pixels_ptr: int = -0x08  # -1: the pixels are inline
    image_pixels: int = 4  # pixels start this far after the name field
    image_fetch: int = 0x20  # the fetch constant, this far after the pixels
    image_fetch_order: str = "le"  # the six dwords' byte order in the zone
    menus: dict = field(default_factory=dict)  # iwmenus' layout for this game


LAYOUTS: dict[str, Layout] = {}


def register(layout: Layout) -> Layout:
    LAYOUTS[layout.name] = layout
    return layout


@dataclass
class Rawfile:
    name: str
    offset: int
    data: bytes


@dataclass
class Image:
    name: str
    offset: int  # of the pixels
    fetch: xenos.FetchConstant
    pixels: bytes

    def rgba(self) -> bytes:
        f = self.fetch
        return xenos.decode(
            f.format, f.width, f.height, self.pixels, f.endian, f.tiled, f.pitch, f.swizzle
        )


def unpack(raw: bytes, layout: Layout) -> bytes:
    """The zone inside a .ff, or the bytes as they are when they are already a zone."""
    if len(raw) >= layout.compressed_at + 2 and struct.unpack_from(">I", raw)[0] == layout.version:
        head = raw[layout.compressed_at : layout.compressed_at + 2]
        if head[0] == 0x78 and int.from_bytes(head, "big") % 31 == 0:
            (size,) = struct.unpack_from(">I", raw, 4)
            out = zlib.decompressobj().decompress(raw[layout.compressed_at :], size + 1)
            if len(out) != size:
                raise ValueError(
                    f"the .ff says {size:#x} bytes unpacked, the stream gave {len(out):#x}"
                )
            return out
    return raw


class Zone:
    def __init__(self, data: bytes, layout: Layout):
        self.d, self.layout = data, layout
        if len(data) < 24:
            raise ValueError("too short for a zone header")
        strings, _, extra, extra_ptr, assets, _ = struct.unpack_from(">6I", data)
        if strings > 1_000_000 or assets > 1_000_000:
            raise ValueError(f"{strings} strings, {assets} assets: not a zone of this layout")
        self.strings, o = self._string_list(24, strings)
        # A second list (bone and tag names in the zones with models) follows the same way.
        self.extra_strings: list[str] = []
        if extra and extra_ptr == INLINE:
            self.extra_strings, o = self._string_list(o, extra)
        self.assets: list[tuple[int, int]] = []
        self.assets_read = False
        if o + 8 * assets <= len(data):
            listed = [struct.unpack_from(">II", data, o + 8 * k) for k in range(assets)]
            # Asset types are small numbers; anything else means a header this reader does not
            # know, and the list is left unread rather than guessed.
            if all(kind < 0x40 for kind, _ in listed):
                self.assets, self.assets_read = listed, True
                o += 8 * assets
        self.data_at = o

    def _string_list(self, at: int, count: int) -> tuple[list[str], int]:
        """count pointers, then a NUL-terminated string for each one that is -1 (a null pointer has
        none and reads as "")."""
        pointers = [struct.unpack_from(">I", self.d, at + 4 * k)[0] for k in range(count)]
        o, out = at + 4 * count, []
        for p in pointers:
            if p != INLINE:
                out.append("")
                continue
            end = self.d.find(b"\0", o)
            if end < 0:
                raise ValueError("a string list runs past the end")
            out.append(self.d[o:end].decode("latin-1"))
            o = end + 1
        return out, o

    def u32(self, at: int) -> int:
        if at < 0 or at + 4 > len(self.d):
            raise ValueError(f"read past the end at {at:#x}")
        return struct.unpack_from(">I", self.d, at)[0]

    def string(self, index: int) -> str | None:
        """A char* field: a 1-based index into the string table; 0 is null."""
        if index == 0:
            return None
        return self.strings[index - 1] if 0 < index <= len(self.strings) else None

    def is_string(self, index: int) -> bool:
        return 0 < index <= len(self.strings)

    def asset_counts(self) -> dict[int, int]:
        counts: dict[int, int] = {}
        for kind, _ in self.assets:
            counts[kind] = counts.get(kind, 0) + 1
        return counts

    def rawfiles(self) -> list[Rawfile]:
        """Every record {name index, length, -1} followed by `length` bytes and a NUL whose name
        is in the string table. A scan, not a walk: the zone's other assets are not parsed."""
        found, seen = [], set()
        d = self.d
        for m in re.finditer(rb"\xff\xff\xff\xff", d[self.data_at :]):
            at = self.data_at + m.start()
            if at < 8:
                continue
            name, length = struct.unpack_from(">II", d, at - 8)
            end = at + 4 + length
            if not self.is_string(name) or not 0 < length < len(d) or end >= len(d) or d[end] != 0:
                continue
            body = d[at + 4 : end]
            if b"\0" in body or at in seen:
                continue
            seen.add(at)
            found.append(Rawfile(self.strings[name - 1], at + 4, body))
        return found

    def images(self) -> list[Image]:
        """Every image record the layout describes whose trailer holds a texture fetch constant."""
        lay, d, found = self.layout, self.d, []
        for m in re.finditer(rb"\xff\xff\xff\xff", d[self.data_at :]):
            name_at = self.data_at + m.start() - lay.image_pixels_ptr
            try:
                name = self.u32(name_at)
                if not self.is_string(name) or self.u32(name_at + lay.image_texture) != INLINE:
                    continue
                width, height = struct.unpack_from(">HH", d, name_at + lay.image_width)
                size = self.u32(name_at + lay.image_size)
            except (ValueError, struct.error):
                continue
            pixels_at = name_at + lay.image_pixels
            fetch_at = pixels_at + size + lay.image_fetch
            if not width or not height or fetch_at + 24 > len(d):
                continue
            try:
                fetch = xenos.FetchConstant.from_bytes(
                    d[fetch_at : fetch_at + 24], lay.image_fetch_order
                )
            except ValueError:
                continue
            if (fetch.width, fetch.height) != (width, height):
                continue
            found.append(
                Image(self.strings[name - 1], pixels_at, fetch, d[pixels_at : pixels_at + size])
            )
        return found


def open_zone(path: Path, layout: Layout) -> Zone:
    return Zone(unpack(path.read_bytes(), layout), layout)


register(
    Layout(
        name="cod2",
        title="Call of Duty 2 (Xbox 360, 415607D1)",
        version=0x68,
        compressed_at=20,
        rawfile_type=0x17,
    )
)
