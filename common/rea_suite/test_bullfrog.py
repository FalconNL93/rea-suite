"""Bullfrog sprites and the `rea-suite bullfrog` commands on files made here: the three pixel
encodings, the palette, the sheet, packed input, each command's text and JSON, and the errors."""

from __future__ import annotations

import contextlib
import io
import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from rea_suite import bfsprites, bullfrog
from rea_suite.bfsprites import Entry
from rea_suite.test_rnc import pack_1, with_header

# 4 x 3: a full row, an empty row, then one see-through pixel, two pixels and one see-through.
RLE = bytes([4, 1, 2, 3, 4, 0, 0, 0xFF, 2, 5, 6, 0])
RLE_PIXELS = bytes([1, 2, 3, 4, 0, 0, 0, 0, 0, 5, 6, 0])
RLE_OPAQUE = bytes([1, 1, 1, 1, 0, 0, 0, 0, 0, 1, 1, 0])


def table(*rows: tuple[int, int, int]) -> bytes:
    return b"".join(struct.pack("<IBB", *row) for row in rows)


def png_size(data: bytes) -> tuple[int, int]:
    assert data.startswith(b"\x89PNG\r\n\x1a\n")
    return struct.unpack_from(">II", data, 16)


def png_rgba(data: bytes) -> bytes:
    """The pixels of a PNG that gxtexture.png() wrote (one IDAT, rows unfiltered)."""
    width, _height = png_size(data)
    rows = zlib.decompress(data[data.index(b"IDAT") + 4 : data.index(b"IEND") - 8])
    return b"".join(rows[at + 1 : at + 1 + width * 4] for at in range(0, len(rows), width * 4 + 1))


class SpriteTest(unittest.TestCase):
    def test_a_table_is_six_bytes_per_sprite(self) -> None:
        self.assertEqual(bfsprites.entries(table((0, 0, 0), (2, 16, 15))), [Entry(0, 0, 0, 0), Entry(1, 2, 16, 15)])  # fmt: skip
        with self.assertRaisesRegex(bfsprites.SpriteError, "6 bytes per sprite"):
            bfsprites.entries(b"\0" * 7)

    def test_rle_rows_end_at_zero_and_keep_skipped_pixels_see_through(self) -> None:
        sprite = bfsprites.decode(b"\x01\x00" + RLE, Entry(0, 2, 4, 3))
        self.assertEqual((sprite.pixels, sprite.opaque, sprite.truncated), (RLE_PIXELS, RLE_OPAQUE, False))  # fmt: skip

    def test_a_sprite_that_does_not_fit_is_marked(self) -> None:
        self.assertTrue(bfsprites.decode(RLE[:8], Entry(0, 0, 4, 3)).truncated)  # the data ends
        self.assertTrue(bfsprites.decode(bytes([5, 1, 2, 3, 4, 5, 0]), Entry(0, 0, 2, 2)).truncated)
        with self.assertRaisesRegex(bfsprites.SpriteError, "past the data"):
            bfsprites.decode(RLE, Entry(3, 99, 4, 3))

    def test_complex_runs_repeat_a_color_and_go_on_in_the_next_row(self) -> None:
        # 8 x 4: two pixels, 4 see-through, 5 of color 9 (into row 1), row end; 8 of color 7 by
        # a count byte; a zero after that full row adds no row; the last row stays see-through.
        data = bytes([2, 1, 2, 0x84, 0x41, 9, 0, 0xFF, 8, 7, 0, 0])
        sprite = bfsprites.decode(data, Entry(0, 0, 8, 4), "complex")
        self.assertEqual(sprite.pixels, bytes([1, 2, 0, 0, 0, 0, 9, 9, 9, 9, 9, 0, 0, 0, 0, 0]) + bytes([7] * 8) + bytes(8))  # fmt: skip
        self.assertEqual(sum(sprite.opaque), 15)
        self.assertFalse(sprite.truncated)
        long_run = bfsprites.decode(bytes([0xC0, 3]), Entry(0, 0, 17, 4), "complex")
        self.assertEqual(long_run.pixels, bytes([3] * 68))

    def test_planar_blocks_hold_a_see_through_bit_and_four_color_bits(self) -> None:
        # 10 x 1 is two blocks. Pixel 0: color 5 (planes 0 and 2). Pixel 1: see-through.
        # Pixel 9: color 15.
        blocks = bytes([0x7F, 0x80, 0, 0x80, 0]) + bytes([0xBF, 0x40, 0x40, 0x40, 0x40])
        sprite = bfsprites.decode(blocks, Entry(0, 0, 10, 1), "planar")
        self.assertEqual(sprite.pixels, bytes([5, 0, 0, 0, 0, 0, 0, 0, 0, 15]))
        self.assertEqual(sprite.opaque, bytes([1, 0, 0, 0, 0, 0, 0, 0, 0, 1]))
        self.assertTrue(bfsprites.decode(blocks[:9], Entry(0, 0, 10, 1), "planar").truncated)

    def test_a_vga_palette_is_scaled_to_8_bits(self) -> None:
        colors = bfsprites.palette(bytes([63, 0, 32]) + bytes(765))
        self.assertEqual(colors[0], (255, 0, 130))
        self.assertEqual(bfsprites.palette(bytes([200, 0, 32]) + bytes(765))[0], (200, 0, 32))
        self.assertEqual(bfsprites.palette(None)[7], (7, 7, 7))
        with self.assertRaisesRegex(bfsprites.SpriteError, "768 bytes"):
            bfsprites.palette(bytes(100))

    def test_a_sheet_puts_the_sprites_side_by_side(self) -> None:
        one = bfsprites.decode(RLE, Entry(0, 0, 4, 3))
        width, height, pixels = bfsprites.sheet([one, one], bfsprites.palette(None))
        self.assertEqual((width, height, len(pixels)), (9, 3, 9 * 3 * 4))
        self.assertEqual(pixels[5 * 4 : 6 * 4], bytes([1, 1, 1, 255]))  # the second sprite's first


class CommandTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        dat = b"\x02\x00" + RLE + RLE
        (self.dir / "SPR.TAB").write_bytes(table((0, 0, 0), (2, 4, 3), (2 + len(RLE), 4, 3)))
        (self.dir / "SPR.DAT").write_bytes(dat)
        (self.dir / "PAL.DAT").write_bytes(bytes(3) + bytes([63, 0, 0]) + bytes(762))
        (self.dir / "packed.rnc").write_bytes(with_header(1, pack_1([[(dat, None)]]), dat))

    def run_command(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = bullfrog.main(["--caller-cwd", str(self.dir), *argv])
        return code, out.getvalue(), err.getvalue()

    def test_rnc_info_and_unpack(self) -> None:
        code, out, _ = self.run_command("rnc", "info", "packed.rnc")
        self.assertEqual(code, 0)
        self.assertIn("RNC method 1, 1 blocks", out)
        self.assertIn("unpacks, both CRCs hold", out)
        row = json.loads(self.run_command("rnc", "info", "packed.rnc", "--json")[1])
        self.assertEqual((row["method"], row["unpacked_size"], row["verified"]), (1, 26, True))
        code, out, _ = self.run_command("rnc", "unpack", "packed.rnc", "-o", "plain.bin")
        self.assertEqual(code, 0)
        self.assertEqual(len((self.dir / "plain.bin").read_bytes()), 26)

    def test_rnc_info_says_why_a_file_does_not_unpack(self) -> None:
        data = bytearray((self.dir / "packed.rnc").read_bytes())
        data[-1] ^= 0xFF
        (self.dir / "bad.rnc").write_bytes(data)
        code, out, _ = self.run_command("rnc", "info", "bad.rnc")
        self.assertEqual(code, 0)
        self.assertIn("does not unpack: the CRC of the packed data", out)
        code, _, err = self.run_command("rnc", "unpack", "SPR.DAT", "-o", "x")
        self.assertEqual(code, 1)
        self.assertIn("rea-suite bullfrog: not an RNC file", err)

    def test_sprites_list_finds_the_data_file_beside_the_table(self) -> None:
        code, out, _ = self.run_command("sprites", "list", "SPR.TAB")
        self.assertEqual(code, 0)
        self.assertIn("    1        0x2   4 x 3        6 pixels", out)
        rows = json.loads(self.run_command("sprites", "list", "SPR.TAB", "--json")[1])
        self.assertEqual(rows[2], {"index": 2, "offset": 14, "width": 4, "height": 3, "pixels": 6, "truncated": False})  # fmt: skip

    def test_sprites_list_marks_a_wrong_encoding(self) -> None:
        # As planar blocks the last sprite needs 15 bytes and the file has 12 left.
        _, out, _ = self.run_command("sprites", "list", "SPR.TAB", "--encoding", "planar")
        self.assertIn("1 of 3 sprites do not fit their size: wrong data file or --encoding?", out)

    def test_sprites_export_writes_a_png_per_sprite_with_the_palette(self) -> None:
        code, out, _ = self.run_command("sprites", "export", "SPR.TAB", "--palette", "PAL.DAT", "-o", "out")  # fmt: skip
        self.assertEqual((code, out.strip()), (0, "2 sprites in out"))
        self.assertEqual(sorted(p.name for p in (self.dir / "out").iterdir()), ["0001.png", "0002.png"])  # fmt: skip
        picture = (self.dir / "out" / "0001.png").read_bytes()
        self.assertEqual(png_size(picture), (4, 3))
        pixels = png_rgba(picture)
        self.assertEqual(pixels[:4], bytes([255, 0, 0, 255]))  # index 1 is the palette's red
        self.assertEqual(pixels[16:20], bytes(4))  # the empty row is see-through

    def test_sprites_export_takes_one_sprite_a_sheet_and_a_packed_data_file(self) -> None:
        code, out, _ = self.run_command("sprites", "export", "SPR.TAB", "--dat", "packed.rnc", "--sprite", "2", "--sheet", "-o", "one")  # fmt: skip
        self.assertEqual((code, out.strip()), (0, "1 sprites in one/sheet.png (no palette: gray)"))
        self.assertEqual(png_size((self.dir / "one" / "sheet.png").read_bytes()), (4, 3))
        code, _, err = self.run_command("sprites", "export", "SPR.TAB", "--sprite", "9", "-o", "one")  # fmt: skip
        self.assertEqual(code, 1)
        self.assertIn("no sprite 9: the table has 3", err)

    def test_a_table_without_its_data_file_names_the_option(self) -> None:
        (self.dir / "LONE.TAB").write_bytes(table((0, 1, 1)))
        code, _, err = self.run_command("sprites", "list", "LONE.TAB")
        self.assertEqual(code, 1)
        self.assertIn("no LONE.DAT beside LONE.TAB: name the data file with --dat", err)


if __name__ == "__main__":
    unittest.main()
