"""idbsp: a map of each layout built here (two lump orders, with and without a signature), read
back, and the entity text parsed."""

from __future__ import annotations

import struct
import unittest

from rea_suite import idbsp
from rea_suite.idbsp import BspError

ENTITIES = b'{\n"classname" "worldspawn"\n"message" "A {test} map"\n}\n{\n"classname" "light"\n"origin" "1 2 3"\n}\n\0'


def build(magic: bytes, version: int, lumps: dict[int, bytes]) -> bytes:
    """A map with the given lumps, in the lump order and count of its layout."""
    layout = idbsp.LAYOUTS[(magic, version)]
    header = len(magic) + 4 + 8 * len(layout.lumps)
    table, body = b"", b""
    for number in range(len(layout.lumps)):
        content = lumps.get(number, b"")
        offset, size = header + len(body), len(content)
        table += struct.pack("<ii", *((size, offset) if layout.size_first else (offset, size)))
        body += content + b"\0" * (-len(content) % 4)
    return magic + struct.pack("<i", version) + table + body


class BspTest(unittest.TestCase):
    def test_each_layout_gives_its_game_its_lumps_and_its_entities(self) -> None:
        for (magic, version), layout in idbsp.LAYOUTS.items():
            with self.subTest(game=layout.game):
                planes = next(n for n, (name, _) in enumerate(layout.lumps) if name == "planes")
                record = layout.lumps[planes][1]
                data = build(magic, version, {layout.entities: ENTITIES, planes: b"p" * record * 3})
                bsp = idbsp.read(data)
                self.assertEqual((bsp.magic, bsp.version, bsp.layout.game), (magic.decode(), version, layout.game))  # fmt: skip
                self.assertEqual(len(bsp.lumps), len(layout.lumps))
                self.assertEqual(bsp.lump("planes").count, 3)
                self.assertEqual(bsp.lump_data(bsp.lump(str(planes))), b"p" * record * 3)
                self.assertEqual(bsp.lump("entities").number, layout.entities)
                self.assertEqual(idbsp.entities(bsp.entity_text())[1], {"classname": "light", "origin": "1 2 3"})  # fmt: skip

    def test_call_of_duty_stores_the_size_before_the_offset(self) -> None:
        data = build(b"IBSP", 59, {29: ENTITIES})
        self.assertEqual(struct.unpack_from("<ii", data, 8 + 8 * 29), (len(ENTITIES), 8 + 8 * 33))
        self.assertEqual(len(idbsp.read(build(b"IBSP", 4, {})).lumps), 39)

    def test_a_lump_that_is_no_whole_number_of_records_has_no_count(self) -> None:
        bsp = idbsp.read(build(b"IBSP", 46, {2: b"p" * 17}))
        self.assertIsNone(bsp.lump("planes").count)
        self.assertIsNone(bsp.lump("entities").count)

    def test_an_unknown_version_and_a_cut_file_are_refused(self) -> None:
        good = build(b"IBSP", 38, {0: ENTITIES})
        for bad in (b"IBSP" + struct.pack("<i", 99), struct.pack("<ii", 12345, 0), good[:40], good[:-8], b"IB"):  # fmt: skip
            with self.assertRaises(BspError):
                idbsp.read(bad)
        with self.assertRaises(BspError):
            idbsp.read(good).lump("nolump")


class EntityTest(unittest.TestCase):
    def test_braces_in_a_value_and_comments_are_read_right(self) -> None:
        rows = idbsp.entities('// made by a tool\n{ "a" "{x}" "b" "" }\n')
        self.assertEqual(rows, [{"a": "{x}", "b": ""}])

    def test_a_key_given_twice_keeps_every_value(self) -> None:
        rows = idbsp.entities('{ "target" "t1" "target" "t2" "target" "t3" }')
        self.assertEqual(rows, [{"target": ["t1", "t2", "t3"]}])

    def test_broken_text_is_refused(self) -> None:
        for bad in ('{ "a" "b"', '"a" "b"', '{ "a" }', "{ { } }", "{ a }", '{ "a" "b }'):
            with self.subTest(text=bad), self.assertRaises(BspError):
                idbsp.entities(bad)


if __name__ == "__main__":
    unittest.main()
