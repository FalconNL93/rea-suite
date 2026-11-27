"""Xenos textures: the tiled address, the endian swaps, the texel formats and the fetch constant, on
synthetic data built here (no game bytes)."""

from __future__ import annotations

import struct
import unittest

from rea_suite import xenos


def tile(linear: bytes, wb: int, hb: int, bpb: int, pb: int) -> bytes:
    """The inverse of untile, from the same address function: rows of elements to a tiled surface."""
    out = bytearray(xenos.level_size(wb, hb, bpb, pb))
    for y in range(hb):
        for x in range(wb):
            dst = xenos.tiled_offset(x, y, pb, bpb) * bpb
            src = (y * wb + x) * bpb
            out[dst : dst + bpb] = linear[src : src + bpb]
    return bytes(out)


def fetch(
    fmt: int, width: int, height: int, endian: int = 0, tiled: bool = False, pitch: int = 0
) -> list[int]:
    d0 = 2 | ((pitch // 32) << 22) | (int(tiled) << 31)
    d1 = fmt | (endian << 6)
    d2 = (width - 1) | ((height - 1) << 13)
    d3 = sum(c << (1 + 3 * i) for i, c in enumerate((0, 1, 2, 3)))
    d5 = 1 << 9
    return [d0, d1, d2, d3, 0, d5]


class TiledAddress(unittest.TestCase):
    def test_is_a_bijection_on_aligned_surfaces(self):
        for bpb in (1, 2, 4, 8, 16):
            for wb, hb in ((32, 32), (64, 32), (32, 64), (96, 64)):
                with self.subTest(bpb=bpb, size=(wb, hb)):
                    seen = {xenos.tiled_offset(x, y, wb, bpb) for y in range(hb) for x in range(wb)}
                    self.assertEqual(len(seen), wb * hb)
                    self.assertEqual(min(seen), 0)
                    self.assertEqual((max(seen) + 1) * bpb, xenos.level_size(wb, hb, bpb, wb))

    def test_untile_inverts_tiling(self):
        for bpb, wb, hb in ((8, 32, 16), (16, 64, 64), (4, 40, 10), (1, 128, 33)):
            with self.subTest(bpb=bpb, size=(wb, hb)):
                pb = (wb + 31) & ~31
                linear = bytes((i * 7 + i // 13) & 255 for i in range(wb * hb * bpb))
                self.assertEqual(
                    xenos.untile(tile(linear, wb, hb, bpb, pb), wb, hb, bpb, pb), linear
                )

    def test_sixteen_byte_runs(self):
        # The tiler moves 16-byte runs: four 4-byte elements of a row stay together.
        for x0 in (0, 4, 8, 28):
            run = [xenos.tiled_offset(x0 + k, 0, 32, 4) for k in range(4)]
            self.assertEqual(run, list(range(run[0], run[0] + 4)))

    def test_short_data_is_refused(self):
        with self.assertRaises(ValueError):
            xenos.untile(bytes(100), 32, 32, 4, 32)


class Swap(unittest.TestCase):
    def test_modes(self):
        data = bytes(range(8))
        self.assertEqual(xenos.swap(data, 0), data)
        self.assertEqual(xenos.swap(data, 1), bytes([1, 0, 3, 2, 5, 4, 7, 6]))
        self.assertEqual(xenos.swap(data, 2), bytes([3, 2, 1, 0, 7, 6, 5, 4]))
        self.assertEqual(xenos.swap(data, 3), bytes([2, 3, 0, 1, 6, 7, 4, 5]))
        with self.assertRaises(ValueError):
            xenos.swap(data, 4)


class Formats(unittest.TestCase):
    def test_dxt1_block(self):
        # Red and blue end points, every texel index 0 (red) except the last (1: blue).
        block = struct.pack("<HHI", 0xF800, 0x001F, 1 << 30)
        rgba = xenos.decode(0x12, 4, 4, block)
        self.assertEqual(rgba[:4], bytes([255, 0, 0, 255]))
        self.assertEqual(rgba[-4:], bytes([0, 0, 255, 255]))

    def test_dxt1_punch_through(self):
        block = struct.pack("<HHI", 0x001F, 0xF800, 3)  # c0 < c1: index 3 is transparent
        self.assertEqual(xenos.decode(0x12, 4, 4, block)[:4], bytes(4))

    def test_dxt5_alpha(self):
        alpha = bytes([255, 0]) + (0).to_bytes(6, "little")  # every index 0: alpha 255
        color = struct.pack("<HHI", 0xFFFF, 0, 0)
        rgba = xenos.decode(0x14, 4, 4, alpha + color)
        self.assertEqual(rgba[:4], bytes([255, 255, 255, 255]))

    def test_8888_with_swap_and_swizzle(self):
        texel = bytes([0x40, 0x30, 0x20, 0x10])  # big-endian 0x40302010
        rgba = xenos.decode(0x06, 1, 1, texel, endian=2)  # 8in32 gives 10 20 30 40
        self.assertEqual(rgba, bytes([0x10, 0x20, 0x30, 0x40]))
        rgba = xenos.decode(0x06, 1, 1, texel, endian=2, swizzle=(2, 1, 0, 5))
        self.assertEqual(rgba, bytes([0x30, 0x20, 0x10, 255]))

    def test_tiled_dxt1_round_trip(self):
        w, h = 64, 32
        wb, hb = w // 4, h // 4
        blocks = b"".join(
            struct.pack("<HHI", 0xF800 if (x + y) % 2 else 0x07E0, 0, 0)
            for y in range(hb)
            for x in range(wb)
        )
        tiled = xenos.swap(tile(blocks, wb, hb, 8, 32), 1)
        self.assertEqual(
            xenos.decode(0x12, w, h, tiled, endian=1, tiled=True, pitch=128),
            xenos.decode(0x12, w, h, blocks),
        )

    def test_unknown_format(self):
        with self.assertRaises(ValueError):
            xenos.decode(0x3F, 4, 4, bytes(64))
        self.assertEqual(xenos.format_for("DXT5"), 0x14)
        with self.assertRaises(ValueError):
            xenos.format_for("rgb9e5")


class Fetch(unittest.TestCase):
    def test_parse(self):
        f = xenos.FetchConstant.parse(fetch(0x14, 128, 64, endian=1, tiled=True, pitch=128))
        self.assertEqual(
            (f.format_name, f.width, f.height, f.endian, f.tiled, f.pitch, f.dimension),
            ("DXT4_5", 128, 64, 1, True, 128, 1),
        )
        self.assertEqual(f.swizzle, (0, 1, 2, 3))

    def test_byte_orders(self):
        dwords = fetch(0x12, 512, 512, 1, True, 512)
        for order, fmt in (("be", ">6I"), ("le", "<6I")):
            f = xenos.FetchConstant.from_bytes(struct.pack(fmt, *dwords), order)
            self.assertEqual((f.width, f.format), (512, 0x12))

    def test_not_a_texture(self):
        dwords = fetch(0x12, 4, 4)
        dwords[0] = (dwords[0] & ~3) | 3  # a vertex fetch constant
        with self.assertRaises(ValueError):
            xenos.FetchConstant.parse(dwords)


class Png(unittest.TestCase):
    def test_header(self):
        data = xenos.png(2, 1, bytes(8))
        self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(struct.unpack(">II", data[16:24]), (2, 1))


if __name__ == "__main__":
    unittest.main()
