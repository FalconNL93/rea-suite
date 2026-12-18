"""buildfmt and buildengine: a GRP, an ART with its palette and a MAP built here, read back, and
the commands on them."""

from __future__ import annotations

import io
import json
import struct
import tempfile
import unittest
import zlib
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from rea_suite import buildengine, buildfmt
from rea_suite.buildfmt import BuildError
from rea_suite.idpack import stored


def grp(files: dict[str, bytes]) -> bytes:
    rows = b"".join(struct.pack("<12si", name.encode(), len(c)) for name, c in files.items())
    return b"KenSilverman" + struct.pack("<i", len(files)) + rows + b"".join(files.values())


def art(first: int, tiles: list[tuple[int, int, int, bytes]]) -> bytes:
    """Tiles of (width, height, picanm, pixels column by column)."""
    count = len(tiles)
    return (
        struct.pack("<4i", 1, 9999, first, first + count - 1)
        + struct.pack(f"<{count}h", *[t[0] for t in tiles])
        + struct.pack(f"<{count}h", *[t[1] for t in tiles])
        + struct.pack(f"<{count}I", *[t[2] for t in tiles])
        + b"".join(t[3] for t in tiles)
    )


def palette() -> bytes:
    colors = bytes(v for n in range(256) for v in (n % 64, 63 - n % 64, 63 if n == 255 else 0))
    return colors + struct.pack("<h", 2) + bytes(2 * 256) + bytes(65536)


def level(version: int, sectors: int = 2, walls: int = 5, sprites: int = 3) -> bytes:
    out = struct.pack("<4i2h", version, 100, -200, 4096, 512, 1)
    out += struct.pack("<H", sectors)
    for n in range(sectors):
        out += struct.pack("<2h2i4hb3B2hb3BBx3h", 4 * n, 4, -8192, 0, 1, 0, 181, 0, -5, 2, 3, 4,
                           414, 0, 7, 1, 0, 0, 200, 10 + n, 20, -1)  # fmt: skip
    out += struct.pack("<H", walls)
    for n in range(walls):
        out += struct.pack("<2i6hb5B3h", n, -n, n + 1, -1, -1, 0, 191, 0, -1, 0, 8, 8, 0, 0, 0, 0, -1)  # fmt: skip
    out += struct.pack("<H", sprites)
    for n in range(sprites):
        out += struct.pack("<3i2hb2Bx2B2b10h", 5, 6, 7, 1, 1405 + n, -3, 0, 32, 64, 64, -1, 2,
                           1, 0, 1024, -1, 0, 0, 0, 3, 4, -1)  # fmt: skip
    return out


def decoded_png(data: bytes) -> tuple[int, int, bytes, bytes, bytes]:
    """Width, height, palette, transparency and the rows of an unfiltered 8-bit PNG."""
    chunks, at = {}, 8
    while at < len(data):
        (size,) = struct.unpack_from(">I", data, at)
        kind, body = data[at + 4 : at + 8], data[at + 8 : at + 8 + size]
        assert struct.unpack_from(">I", data, at + 8 + size)[0] == zlib.crc32(kind + body)
        chunks[kind] = body
        at += 12 + size
    width, height, depth, color = struct.unpack_from(">IIBB", chunks[b"IHDR"])
    assert (depth, color) == (8, 3)
    raw = zlib.decompress(chunks[b"IDAT"])
    rows = b"".join(raw[y * (width + 1) + 1 : (y + 1) * (width + 1)] for y in range(height))
    return width, height, chunks[b"PLTE"], chunks[b"tRNS"], rows


# A 3 by 2 tile: columns (1, 4), (2, 5), (3, 255), so its rows are 1 2 3 and 4 5 255.
PIXELS = bytes([1, 4, 2, 5, 3, 255])
# 5 frames forward, center -3 and +2, speed 4.
PICANM = 5 | (2 << 6) | (0xFD << 8) | (2 << 16) | (4 << 24)


class GrpTest(unittest.TestCase):
    def test_files_lie_back_to_back_after_the_directory(self) -> None:
        data = grp({"DUKE.RTS": b"rts!", "E1L1.MAP": b"map bytes", "EMPTY.TXT": b""})
        entries = buildfmt.grp_entries(data)
        self.assertEqual([(e.name, e.size, e.offset) for e in entries],
                         [("DUKE.RTS", 4, 64), ("E1L1.MAP", 9, 68), ("EMPTY.TXT", 0, 77)])  # fmt: skip
        self.assertEqual(stored(data, entries[1]), b"map bytes")

    def test_a_cut_grp_and_another_signature_are_refused(self) -> None:
        data = grp({"A.TXT": b"12345"})
        for bad in (data[:-1], data[:20], b"BenSilverman" + data[12:]):
            with self.assertRaises(BuildError):
                buildfmt.grp_entries(bad)


class ArtTest(unittest.TestCase):
    def test_tiles_keep_their_number_size_and_place(self) -> None:
        data = art(256, [(0, 0, 0, b""), (3, 2, PICANM, PIXELS), (1, 1, 0, b"\x07")])
        a = buildfmt.read_art(data)
        self.assertEqual((a.version, a.declared_tiles, a.first, a.last), (1, 9999, 256, 258))
        self.assertEqual([(t.number, t.width, t.height, t.size) for t in a.tiles],
                         [(256, 0, 0, 0), (257, 3, 2, 6), (258, 1, 1, 1)])  # fmt: skip
        self.assertEqual(a.tiles[2].offset, a.tiles[1].offset + 6)
        self.assertEqual(buildfmt.tile_rows(data, a.tiles[1]), bytes([1, 2, 3, 4, 5, 255]))

    def test_the_animation_bits_are_split(self) -> None:
        tile = buildfmt.read_art(art(0, [(3, 2, PICANM, PIXELS)])).tiles[0]
        self.assertEqual(tile.animation(), {"frames": 5, "type": "forward", "x_offset": -3, "y_offset": 2, "speed": 4})  # fmt: skip

    def test_a_cut_art_and_another_version_are_refused(self) -> None:
        data = art(0, [(3, 2, 0, PIXELS)])
        for bad in (data[:-1], data[:20], struct.pack("<i", 2) + data[4:], data[:8] + struct.pack("<2i", 5, 4)):  # fmt: skip
            with self.assertRaises(BuildError):
                buildfmt.read_art(bad)

    def test_the_palette_is_scaled_from_six_bits(self) -> None:
        colors, shades = buildfmt.read_palette(palette())
        self.assertEqual((len(colors), shades), (768, 2))
        self.assertEqual(colors[:3], bytes([0, 255, 0]))
        self.assertEqual(colors[3 * 63 : 3 * 64], bytes([255, 0, 0]))
        self.assertEqual(colors[3 * 32], (32 << 2) | (32 >> 4))
        with self.assertRaises(BuildError):
            buildfmt.read_palette(bytes([64]) + palette()[1:])
        with self.assertRaises(BuildError):
            buildfmt.read_palette(bytes(700))

    def test_the_png_keeps_the_palette_indexes_and_makes_255_transparent(self) -> None:
        colors, _ = buildfmt.read_palette(palette())
        width, height, plte, trns, rows = decoded_png(buildfmt.png(3, 2, bytes([1, 2, 3, 4, 5, 255]), colors))  # fmt: skip
        self.assertEqual((width, height, plte, rows), (3, 2, colors, bytes([1, 2, 3, 4, 5, 255])))
        self.assertEqual((trns[254], trns[255], len(trns)), (255, 0, 256))


class MapTest(unittest.TestCase):
    def test_versions_7_to_9_read_the_same_records(self) -> None:
        for version in (7, 8, 9):
            m = buildfmt.read_map(level(version))
            self.assertEqual((m["version"], len(m["sectors"]), len(m["walls"]), len(m["sprites"])), (version, 2, 5, 3))  # fmt: skip
            self.assertEqual(
                m["start"], {"x": 100, "y": -200, "z": 4096, "angle": 512, "sector": 1}
            )
            self.assertEqual(m["trailing_bytes"], 0)
        sector, wall, sprite = m["sectors"][1], m["walls"][4], m["sprites"][2]
        self.assertEqual((sector["wallptr"], sector["ceilingz"], sector["ceilingshade"], sector["ceilingpal"],
                          sector["floorpicnum"], sector["floorshade"], sector["visibility"], sector["lotag"],
                          sector["hitag"], sector["extra"]), (4, -8192, -5, 2, 414, 7, 200, 11, 20, -1))  # fmt: skip
        self.assertEqual((wall["x"], wall["y"], wall["point2"], wall["nextwall"], wall["picnum"], wall["shade"],
                          wall["xrepeat"], wall["extra"]), (4, -4, 5, -1, 191, -1, 8, -1))  # fmt: skip
        self.assertEqual((sprite["z"], sprite["picnum"], sprite["shade"], sprite["clipdist"], sprite["xrepeat"],
                          sprite["xoffset"], sprite["yoffset"], sprite["sectnum"], sprite["ang"], sprite["owner"],
                          sprite["lotag"], sprite["hitag"]), (7, 1407, -3, 32, 64, -1, 2, 1, 1024, -1, 3, 4))  # fmt: skip

    def test_an_older_version_and_a_cut_map_are_refused(self) -> None:
        data = level(7)
        for bad in (level(6), data[:-1], data[:21], data[:10]):
            with self.assertRaises(BuildError):
                buildfmt.read_map(bad)
        self.assertEqual(buildfmt.read_map(data + b"xy")["trailing_bytes"], 2)


class CommandTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.game = self.root / "game"
        self.game.mkdir()
        self.art = art(0, [(0, 0, 0, b""), (3, 2, PICANM, PIXELS), (1, 1, 0, b"\x07")])
        (self.game / "TILES000.ART").write_bytes(self.art)
        (self.game / "PALETTE.DAT").write_bytes(palette())
        (self.game / "E1L1.MAP").write_bytes(level(7))
        files = {"TILES000.ART": self.art, "E1L1.MAP": level(7), "..": b"odd name"}
        (self.game / "DUKE3D.GRP").write_bytes(grp(files))

    def run_command(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = buildengine.main(["--caller-cwd", str(self.root), *argv])
        return code, out.getvalue(), err.getvalue()

    def test_a_grp_lists_and_extracts(self) -> None:
        code, out, _ = self.run_command(
            "grp", "list", "game/DUKE3D.GRP", "--glob", "*.map", "--json"
        )
        result = json.loads(out)
        self.assertEqual((code, result["entries"], [f["name"] for f in result["files"]]), (0, 3, ["E1L1.MAP"]))  # fmt: skip
        code, _, _ = self.run_command("grp", "extract", "game/DUKE3D.GRP", "*", "--out", "out")
        self.assertEqual(code, 0)
        self.assertEqual((self.root / "out/TILES000.ART").read_bytes(), self.art)
        self.assertEqual(sorted(p.name for p in (self.root / "out").iterdir()), [".%2E", "E1L1.MAP", "TILES000.ART"])  # fmt: skip
        code, _, err = self.run_command("grp", "extract", "game/DUKE3D.GRP", "*", "--out", "game/x")
        self.assertEqual(code, 2)
        self.assertIn("inside the archive's folder", err)

    def test_tiles_list_and_come_out_as_png(self) -> None:
        _, out, _ = self.run_command("art", "list", "game/TILES000.ART", "--json")
        result = json.loads(out)
        self.assertEqual((result["tiles"], result["filled_tiles"], result["pixels"]), (3, 2, 7))
        self.assertEqual([t["tile"] for t in result["tile_list"]], [1, 2])
        self.assertEqual((result["tile_list"][0]["type"], result["tile_list"][0]["picanm"]), ("forward", f"{PICANM:#010x}"))  # fmt: skip
        _, out, _ = self.run_command("art", "list", "game/TILES000.ART", "--all")
        self.assertEqual(len(out.splitlines()), 3)
        self.assertIn("5 frames forward, speed 4", out)
        code, _, _ = self.run_command("art", "extract", "game/TILES000.ART", "--palette", "game/PALETTE.DAT", "--out", "out")  # fmt: skip
        self.assertEqual(code, 0)
        self.assertEqual(sorted(p.name for p in (self.root / "out").iterdir()), ["tile0001.png", "tile0002.png"])  # fmt: skip
        width, height, _, _, rows = decoded_png((self.root / "out/tile0001.png").read_bytes())
        self.assertEqual((width, height, rows), (3, 2, bytes([1, 2, 3, 4, 5, 255])))
        code, _, _ = self.run_command("art", "extract", "game/TILES000.ART", "--palette", "game/PALETTE.DAT", "--tile", "0", "--out", "none")  # fmt: skip
        self.assertEqual(code, 1)

    def test_a_map_gives_its_counts_and_its_records(self) -> None:
        _, out, _ = self.run_command("map", "info", "game/E1L1.MAP", "--json")
        self.assertEqual(json.loads(out), {"version": 7, "start": {"x": 100, "y": -200, "z": 4096, "angle": 512, "sector": 1},
                                           "trailing_bytes": 0, "sectors": 2, "walls": 5, "sprites": 3})  # fmt: skip
        _, out, _ = self.run_command("map", "list", "game/E1L1.MAP", "--json")
        self.assertEqual(json.loads(out)["sprites"][0]["picnum"], 1405)
        _, out, _ = self.run_command("map", "list", "game/E1L1.MAP")
        self.assertEqual(len(out.splitlines()), 10)
        self.assertTrue(out.startswith("sector 0: wallptr=0 wallnum=4"))

    def test_a_wrong_file_is_an_error_not_a_traceback(self) -> None:
        for argv in (("grp", "info", "game/E1L1.MAP"), ("art", "info", "game/E1L1.MAP"),
                     ("map", "info", "game/DUKE3D.GRP"), ("map", "info", "missing.map")):  # fmt: skip
            code, _, err = self.run_command(*argv)
            self.assertEqual(code, 2)
            self.assertTrue(err.startswith("build: "))


if __name__ == "__main__":
    unittest.main()
