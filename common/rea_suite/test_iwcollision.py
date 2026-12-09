"""A map zone's collision world: the walk of its arrays and the resolution of its plane references,
on a synthetic zone built here to the CoD2 layout (no game bytes). REA_COD2_MAP_ZONES (map .ff
files, separated by the path separator) also reads the real zones."""

from __future__ import annotations

import os
import struct
import unittest
from pathlib import Path

from rea_suite import iwcollision, iwworld, iwzone

LAYOUT = iwzone.LAYOUTS["cod2"]
COLLISION = iwcollision.LAYOUTS["cod2"]
INLINE = 0xFFFFFFFF
MEMORY = 0x1000  # where the walk's memory starts in the zone's block


def be(*words: int) -> bytes:
    return struct.pack(f">{len(words)}I", *words)


def zone_bytes(bad_reference: bool = False) -> bytes:
    out = be(1, INLINE, 0, 0, 2, INLINE) + be(INLINE) + b"maps/mp/mp_test.d3dbsp\0"
    out += be(7, INLINE, 8, INLINE)
    entities = b'{\n"classname" "worldspawn"\n}\n\0'
    header = bytearray(0x110)
    header[0:4] = be(1)
    counts = {
        0x0C: 2,
        0x14: 2,
        0x1C: 1,
        0x54: 1,
        0x5C: 1,
        0x64: 1,
        0x84: 1,
        0x88: 2,
        0x94: len(entities),
    }
    for offset, n in counts.items():
        header[offset : offset + 8] = be(n, INLINE)
    out += bytes(header) + b"xmodel/printable_tail"  # the static models' end may be printable
    out += b"mtl_a".ljust(64, b"\0") + be(1, 2) + b"mtl_b".ljust(64, b"\0") + be(3, 4)
    # The walk's memory: materials 0, brush sides 144, the plane 160, nodes 180, the triangle 188,
    # the border 260, the partition 288. The partition's pointers give the constant, MEMORY.
    plane = MEMORY + 160
    reference = plane + 20 if bad_reference else plane
    out += be(INLINE, 7) + be(reference + 1, 7)  # side 0 inlines the plane, side 1 refers to it
    out += struct.pack(">4f", 0.0, 0.0, 1.0, 64.0) + be(0x02000000)  # the plane
    out += be(plane + 1, 0)  # node 0 refers to it
    out += bytes(72) + bytes(28)  # a triangle, a border
    out += be(0x01010000, MEMORY + 188 + 1, MEMORY + 260 + 1)  # the partition
    out += b"\x01\x02" + entities
    return out + bytes(32)


class ReadTest(unittest.TestCase):
    def read(self, data: bytes) -> iwcollision.Collision:
        z = iwzone.Zone(data, LAYOUT)
        return iwcollision.read(z, z.data_at, COLLISION)

    def test_walks_to_the_entity_text_and_resolves_the_planes(self):
        c = self.read(zone_bytes())
        self.assertEqual(c.arrays["materials"].count, 2)
        self.assertEqual(len(c.planes), 1)
        self.assertEqual(struct.unpack(">4f", c.planes[0][:16]), (0.0, 0.0, 1.0, 64.0))
        self.assertEqual(c.plane_of["brushsides"], [0, 0])
        self.assertEqual(c.plane_of["nodes"], [0])
        self.assertEqual(c.visibility.count * c.visibility.record, 2)
        self.assertEqual(c.memory_constant, MEMORY)
        self.assertEqual(c.partition_refs, [(0, 0)])

    def test_a_reference_to_no_plane_is_refused(self):
        with self.assertRaisesRegex(ValueError, "hits no plane"):
            self.read(zone_bytes(bad_reference=True))

    def test_a_wrong_count_does_not_reach_the_entity_text(self):
        data = bytearray(zone_bytes())
        z = iwzone.Zone(bytes(data), LAYOUT)
        at = z.data_at + 0x94
        data[at : at + 4] = be(5)
        with self.assertRaisesRegex(ValueError, "entity text"):
            self.read(bytes(data))


@unittest.skipUnless(os.environ.get("REA_COD2_MAP_ZONES"), "REA_COD2_MAP_ZONES: real map zones")
class RealZonesTest(unittest.TestCase):
    def test_every_zone_reads(self):
        for name in os.environ["REA_COD2_MAP_ZONES"].split(os.pathsep):
            with self.subTest(zone=Path(name).name):
                z = iwzone.open_zone(Path(name), LAYOUT)
                w = iwworld.locate(z, iwworld.WORLD_LAYOUTS["cod2"])
                c = iwcollision.read(z, w.col_map_at, COLLISION)
                self.assertGreater(len(c.planes), 0)


if __name__ == "__main__":
    unittest.main()
