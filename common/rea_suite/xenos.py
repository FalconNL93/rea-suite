"""Xbox 360 (Xenos) textures to RGBA and PNG: the GPU's texture fetch constant (six dwords: format,
endian swap, tiling, pitch, size, swizzle), the tiled layout of a 2D level, the endian swaps, and
the texel formats games ship most (DXT1, DXT2/3, DXT4/5, DXN, 8, 8_8, 5_6_5, 1_5_5_5, 4_4_4_4,
8_8_8_8). The field layout and the tiled address are the hardware's as Xenia's `xenos.h` and
`texture_address.cc` and the XDK's `XGAddress2DTiledOffset` describe them; the code is the suite's.
Only the base level is decoded.

  FetchConstant.parse(six_dwords) -> FetchConstant      fields of a texture fetch constant
  untile(data, width_blocks, height_blocks, bytes_per_block, pitch_blocks) -> bytes
  swap(data, endian) -> bytes                           0 none, 1 8in16, 2 8in32, 3 16in32
  decode(fmt, width, height, data, endian=0, tiled=False, pitch=None, swizzle=None) -> bytes
  png(width, height, rgba) -> bytes
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from rea_suite.gxtexture import png

__all__ = ["ENDIAN", "FORMATS", "FetchConstant", "decode", "level_size", "png", "swap", "untile"]

# GPUTEXTUREFORMAT: (name, block width (= height), bytes per block)
FORMATS = {
    0x02: ("8", 1, 1),
    0x03: ("1_5_5_5", 1, 2),
    0x04: ("5_6_5", 1, 2),
    0x06: ("8_8_8_8", 1, 4),
    0x0A: ("8_8", 1, 2),
    0x0F: ("4_4_4_4", 1, 2),
    0x12: ("DXT1", 4, 8),
    0x13: ("DXT2_3", 4, 16),
    0x14: ("DXT4_5", 4, 16),
    0x31: ("DXN", 4, 16),
}
NAMES = {v[0].lower(): k for k, v in FORMATS.items()} | {"dxt3": 0x13, "dxt5": 0x14, "argb": 0x06}
ENDIAN = {"none": 0, "8in16": 1, "8in32": 2, "16in32": 3}
# Swizzle selectors: the source component for each of R, G, B, A.
X, Y, Z, W, ZERO, ONE = 0, 1, 2, 3, 4, 5
IDENTITY = (X, Y, Z, W)


def _bits(value: int, low: int, count: int) -> int:
    return (value >> low) & ((1 << count) - 1)


@dataclass(frozen=True)
class FetchConstant:
    """A texture fetch constant's fields that say how to read the base level."""

    type: int
    pitch: int  # texels; the hardware stores pitch / 32
    tiled: bool
    format: int
    endian: int
    base_address: int
    width: int
    height: int
    swizzle: tuple[int, int, int, int]
    dimension: int  # 0 1D, 1 2D, 2 3D, 3 cube

    @classmethod
    def parse(cls, dwords: tuple[int, ...] | list[int]) -> FetchConstant:
        if len(dwords) != 6:
            raise ValueError(f"a texture fetch constant is 6 dwords, not {len(dwords)}")
        d0, d1, d2, d3, _, d5 = dwords
        if _bits(d0, 0, 2) != 2:
            raise ValueError(f"fetch constant type {_bits(d0, 0, 2)}: not a texture (2)")
        return cls(
            type=_bits(d0, 0, 2),
            pitch=_bits(d0, 22, 9) * 32,
            tiled=bool(_bits(d0, 31, 1)),
            format=_bits(d1, 0, 6),
            endian=_bits(d1, 6, 2),
            base_address=_bits(d1, 12, 20) << 12,
            width=_bits(d2, 0, 13) + 1,
            height=_bits(d2, 13, 13) + 1,
            swizzle=tuple(_bits(d3, 1 + 3 * i, 3) for i in range(4)),  # type: ignore[arg-type]
            dimension=_bits(d5, 9, 2),
        )

    @classmethod
    def from_bytes(cls, raw: bytes, order: str = "be") -> FetchConstant:
        if len(raw) != 24:
            raise ValueError(f"a texture fetch constant is 24 bytes, not {len(raw)}")
        return cls.parse(struct.unpack(("<" if order == "le" else ">") + "6I", raw))

    @property
    def format_name(self) -> str:
        return FORMATS.get(self.format, (f"{self.format:#x}",))[0]


def _log2(n: int) -> int:
    return n.bit_length() - 1


def tiled_offset(x: int, y: int, pitch_blocks: int, bytes_per_block: int) -> int:
    """The element index of (x, y) in a tiled 2D surface whose rows are pitch_blocks wide
    (XGAddress2DTiledOffset): 32x32-element macro tiles, interleaved micro tiles."""
    aligned = (pitch_blocks + 31) & ~31
    log_bpp = _log2(bytes_per_block)
    macro = ((x >> 5) + (y >> 5) * (aligned >> 5)) << (log_bpp + 7)
    micro = ((x & 7) + ((y & 6) << 2)) << log_bpp
    offset = (
        macro + ((micro & ~15) << 1) + (micro & 15) + ((y & 8) << (3 + log_bpp)) + ((y & 1) << 4)
    )
    return (
        ((offset & ~511) << 3)
        + ((offset & 448) << 2)
        + (offset & 63)
        + ((y & 16) << 7)
        + (((((y & 8) >> 2) + (x >> 3)) & 3) << 6)
    ) >> log_bpp


def level_size(
    width_blocks: int, height_blocks: int, bytes_per_block: int, pitch_blocks: int
) -> int:
    """Bytes a tiled base level reaches: the furthest element of its last 32x32 macro tile, with the
    pitch and the height rounded up to 32 elements (small elements spread wider than 32x32)."""
    aw = max((pitch_blocks + 31) & ~31, (width_blocks + 31) & ~31)
    ah = (height_blocks + 31) & ~31
    last = max(
        tiled_offset(x, y, aw, bytes_per_block)
        for y in range(ah - 32, ah)
        for x in range(aw - 32, aw)
    )
    return (last + 1) * bytes_per_block


def untile(
    data: bytes, width_blocks: int, height_blocks: int, bytes_per_block: int, pitch_blocks: int
) -> bytes:
    """Rows of elements, left to right, from a tiled surface."""
    if bytes_per_block not in (1, 2, 4, 8, 16):
        raise ValueError(f"{bytes_per_block} bytes per element: the tiler takes 1, 2, 4, 8 or 16")
    need = level_size(width_blocks, height_blocks, bytes_per_block, pitch_blocks)
    if len(data) < need:
        raise ValueError(f"a tiled level of this size needs {need:#x} bytes, {len(data):#x} given")
    out = bytearray(width_blocks * height_blocks * bytes_per_block)
    for y in range(height_blocks):
        row = y * width_blocks * bytes_per_block
        for x in range(width_blocks):
            src = tiled_offset(x, y, pitch_blocks, bytes_per_block) * bytes_per_block
            dst = row + x * bytes_per_block
            out[dst : dst + bytes_per_block] = data[src : src + bytes_per_block]
    return bytes(out)


def swap(data: bytes, endian: int) -> bytes:
    """The GPU's endian swap: 1 swaps bytes in 16-bit words, 2 bytes in 32-bit words, 3 halves."""
    if endian == 0:
        return bytes(data)
    b = bytearray(data[: len(data) & ~3]) if endian != 1 else bytearray(data[: len(data) & ~1])
    if endian == 1:
        b[0::2], b[1::2] = b[1::2], b[0::2]
    elif endian == 2:
        b[0::4], b[1::4], b[2::4], b[3::4] = b[3::4], b[2::4], b[1::4], b[0::4]
    elif endian == 3:
        b[0::4], b[1::4], b[2::4], b[3::4] = b[2::4], b[3::4], b[0::4], b[1::4]
    else:
        raise ValueError(f"endian mode {endian}: 0..3")
    return bytes(b)


def _565(v: int) -> tuple[int, int, int]:
    r, g, b = (v >> 11) & 31, (v >> 5) & 63, v & 31
    return (r << 3) | (r >> 2), (g << 2) | (g >> 4), (b << 3) | (b >> 2)


def _color_block(block: bytes, punch: bool) -> list[tuple[int, int, int, int]]:
    c0, c1, bits = struct.unpack("<HHI", block)
    a, b = _565(c0), _565(c1)
    if c0 > c1 or not punch:
        p = [(*a, 255), (*b, 255)]
        p += [tuple((2 * a[i] + b[i]) // 3 for i in range(3)) + (255,)]
        p += [tuple((a[i] + 2 * b[i]) // 3 for i in range(3)) + (255,)]
    else:
        p = [
            (*a, 255),
            (*b, 255),
            tuple((a[i] + b[i]) // 2 for i in range(3)) + (255,),
            (0, 0, 0, 0),
        ]
    return [p[(bits >> (2 * i)) & 3] for i in range(16)]  # type: ignore[misc]


def _alpha_block(block: bytes) -> list[int]:
    a0, a1 = block[0], block[1]
    bits = int.from_bytes(block[2:8], "little")
    if a0 > a1:
        table = [a0, a1] + [((7 - i) * a0 + i * a1) // 7 for i in range(1, 7)]
    else:
        table = [a0, a1] + [((5 - i) * a0 + i * a1) // 5 for i in range(1, 5)] + [0, 255]
    return [table[(bits >> (3 * i)) & 7] for i in range(16)]


def _texel(fmt: int, raw: bytes) -> tuple[int, int, int, int]:
    """One texel's components X, Y, Z, W (as the swizzle names them), from little-endian bytes."""
    if fmt == 0x02:
        return raw[0], raw[0], raw[0], raw[0]
    if fmt == 0x0A:
        return raw[0], raw[1], 0, 255
    v = int.from_bytes(raw, "little")
    if fmt == 0x06:
        return v & 255, (v >> 8) & 255, (v >> 16) & 255, v >> 24
    if fmt == 0x04:
        r, g, b = _565(v)
        return b, g, r, 255
    if fmt == 0x03:
        five = [(v >> s) & 31 for s in (0, 5, 10)]
        x, y, z = ((c << 3) | (c >> 2) for c in five)
        return x, y, z, 255 * (v >> 15)
    if fmt == 0x0F:
        return tuple(((v >> s) & 15) * 17 for s in (0, 4, 8, 12))  # type: ignore[return-value]
    raise ValueError(f"format {fmt:#x}")


def decode(
    fmt: int,
    width: int,
    height: int,
    data: bytes,
    endian: int = 0,
    tiled: bool = False,
    pitch: int | None = None,
    swizzle: tuple[int, int, int, int] | None = None,
) -> bytes:
    """The base level as RGBA, row by row. `pitch` is in texels (default the width rounded up to
    32 texels, or 32 blocks for a block format when tiled); `swizzle` picks R, G, B, A from the
    components (X, Y, Z, W, 0, 1); block formats ignore it, as their components are colors."""
    if fmt not in FORMATS:
        raise ValueError(
            f"format {fmt:#x} is not one this decoder reads ({', '.join(FORMATS[f][0] for f in FORMATS)})"
        )
    name, bw, bpb = FORMATS[fmt]
    wb, hb = (width + bw - 1) // bw, (height + bw - 1) // bw
    pb = (pitch // bw if pitch else (wb + 31) & ~31) if tiled else wb
    data = swap(data, endian)
    if tiled:
        data = untile(data, wb, hb, bpb, pb)
    elif len(data) < wb * hb * bpb:
        raise ValueError(
            f"{name} {width}x{height} needs {wb * hb * bpb:#x} bytes, {len(data):#x} given"
        )
    out = bytearray(width * height * 4)

    def put(x: int, y: int, rgba: tuple[int, int, int, int]) -> None:
        if x < width and y < height:
            o = (y * width + x) * 4
            out[o : o + 4] = bytes(rgba)

    if bw == 4:
        for by in range(hb):
            for bx in range(wb):
                at = (by * wb + bx) * bpb
                block = data[at : at + bpb]
                if fmt == 0x12:
                    texels = _color_block(block, True)
                elif fmt == 0x31:
                    rs, gs = _alpha_block(block[:8]), _alpha_block(block[8:])
                    texels = [(rs[i], gs[i], 0, 255) for i in range(16)]
                else:
                    colors = _color_block(block[8:], False)
                    if fmt == 0x13:
                        alpha = [
                            ((int.from_bytes(block[:8], "little") >> (4 * i)) & 15) * 17
                            for i in range(16)
                        ]
                    else:
                        alpha = _alpha_block(block[:8])
                    texels = [(*colors[i][:3], alpha[i]) for i in range(16)]
                for i, t in enumerate(texels):
                    put(bx * 4 + i % 4, by * 4 + i // 4, t)
        return bytes(out)
    sw = swizzle or IDENTITY
    for y in range(height):
        for x in range(width):
            at = (y * wb + x) * bpb
            comp = _texel(fmt, data[at : at + bpb]) + (0, 255)
            put(x, y, tuple(comp[s] for s in sw))  # type: ignore[arg-type]
    return bytes(out)


def format_for(name: str) -> int:
    """A format by its name (dxt1, dxt5, 8_8_8_8, ...) or number."""
    key = name.strip().lower()
    if key in NAMES:
        return NAMES[key]
    try:
        return int(key, 0)
    except ValueError:
        raise ValueError(
            f"format {name!r}: one of {', '.join(sorted(NAMES))} or a number"
        ) from None
