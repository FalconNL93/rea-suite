"""A map zone's world: the collision and render world headers, on synthetic zones built here to the
CoD2 layout (no game bytes). REA_COD2_MAP_ZONES (a list of map .ff files, separated by the path
separator) also runs `locate` on the real zones and checks that each one gives a world."""

from __future__ import annotations

import contextlib
import io
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path

from rea_suite import iwworld, iwzone, xbox360

LAYOUT = iwzone.LAYOUTS["cod2"]
WORLD = iwworld.WORLD_LAYOUTS["cod2"]
INLINE = 0xFFFFFFFF


def be(*words: int) -> bytes:
    return struct.pack(f">{len(words)}I", *words)


def header(strings: list[str], kinds: list[int]) -> bytes:
    out = be(len(strings), INLINE, 0, 0, len(kinds), INLINE) + be(*([INLINE] * len(strings)))
    out += b"".join(s.encode() + b"\0" for s in strings)
    return out + b"".join(be(k, INLINE) for k in kinds)


def gfx_header(name: int, vertices: int) -> bytes:
    """The render world's first words: name, a count, {count, -1} x 2, {1, -1}, two words, then
    the vertex {count, -1} at +0x28."""
    return be(name, 0x112C, 0x1058, INLINE, 0xF59, INLINE, 1, INLINE, 0x41518F7D, 0x30000000) + be(
        vertices, INLINE
    )


def map_zone(decoy: bool = False, second: bool = False) -> bytes:
    strings = ["maps/mp/mp_test.d3dbsp", "mp_test"]
    zone = header(strings, [7, 23, 2, 8, 17])
    zone += be(1, 0x104, INLINE, 0x3C53, INLINE, 0, 0, 0x47950, INLINE) + bytes(
        4 * iwworld.HEADER_WORDS
    )
    if decoy:  # the name index again, without a render world's shape
        zone += be(1, 5, INLINE, 7, 0, 0, 0, 0) + bytes(64)
    zone += gfx_header(1, 1000) + bytes(1000 * WORLD.vertex_size)
    if second:
        zone += gfx_header(1, 20)
    return zone + bytes(64)


class LocateTest(unittest.TestCase):
    def test_finds_both_worlds_and_their_counts(self):
        z = iwzone.Zone(map_zone(decoy=True), LAYOUT)
        w = iwworld.locate(z, WORLD)
        self.assertEqual(w.name, "maps/mp/mp_test.d3dbsp")
        self.assertEqual(w.col_map_at, z.data_at)
        self.assertEqual(w.col_map_counts, [(4, 0x104), (0xC, 0x3C53), (0x1C, 0x47950)])
        self.assertEqual(w.vertex_count, 1000)
        self.assertEqual(struct.unpack_from(">I", z.d, w.gfx_map_at + 0x28)[0], 1000)
        self.assertIn((0x28, 1000), w.gfx_map_counts)

    def test_two_render_world_headers_are_refused(self):
        z = iwzone.Zone(map_zone(second=True), LAYOUT)
        with self.assertRaisesRegex(ValueError, "2 render world headers"):
            iwworld.locate(z, WORLD)

    def test_a_zone_without_a_collision_world_first_is_refused(self):
        z = iwzone.Zone(header(["a"], [23]) + be(1, 1, INLINE) + b"x\0", LAYOUT)
        with self.assertRaisesRegex(ValueError, "not a map zone"):
            iwworld.locate(z, WORLD)

    def test_cli_prints_the_world(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mp_test.zone"
            path.write_bytes(map_zone())
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = xbox360.main(["--caller-cwd", tmp, "zone", "world", str(path)])
        self.assertEqual(code, 0)
        info = json.loads(out.getvalue())
        self.assertEqual(info["name"], "maps/mp/mp_test.d3dbsp")
        self.assertEqual(info["gfxMap"]["vertices"], 1000)
        self.assertEqual(info["colMap"]["counts"]["0x4"], 0x104)


@unittest.skipUnless(os.environ.get("REA_COD2_MAP_ZONES"), "REA_COD2_MAP_ZONES: real map zones")
class RealZonesTest(unittest.TestCase):
    def test_every_zone_gives_one_world(self):
        for name in os.environ["REA_COD2_MAP_ZONES"].split(os.pathsep):
            with self.subTest(zone=Path(name).name):
                w = iwworld.locate(iwzone.open_zone(Path(name), LAYOUT), WORLD)
                self.assertTrue(w.name and w.name.endswith(".d3dbsp"))
                self.assertGreater(w.vertex_count, 0)


if __name__ == "__main__":
    unittest.main()
