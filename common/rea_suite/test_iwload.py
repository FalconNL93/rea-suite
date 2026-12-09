"""iwload on a synthetic image: a small loader that reads a zone's list header and asset array the way
CoD2's does, through hooked stream reads. Opt-in, a real zone: REA_COD2_XEX (default_mp.xex) and
REA_COD2_MAP_ZONE (a map's .ff); about a minute."""

from __future__ import annotations

import hashlib
import os
import struct
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

from rea_suite import iwload, ppc
from rea_suite.test_xenon import BLR, MFLR_R12, MTLR_R12, addi, bl, d, li

BASE = 0x82000000
LIST_POINTER = BASE + 0x1000
READ = BASE + 0x100


def fake_image() -> tuple[ppc.Image, iwload.LoadLayout]:
    # dest = *LIST_POINTER; read(dest, 0x18); dest[0x14] = dest + 0x18; read(dest + 0x18, 8 * 2)
    code = [MFLR_R12, d(36, 12, 1, -8), d(15, 9, 0, LIST_POINTER >> 16)]
    code += [d(32, 30, 9, LIST_POINTER & 0xFFFF), addi(3, 30, 0), li(4, 0x18)]
    code += [bl(READ - (BASE + 4 * len(code)))]
    code += [addi(3, 30, 0x18), d(36, 3, 30, 0x14), li(4, 16)]
    code += [bl(READ - (BASE + 4 * len(code)))]
    code += [d(32, 12, 1, -8), MTLR_R12, BLR]
    data = bytearray(0x2000)
    data[: 4 * len(code)] = struct.pack(f">{len(code)}I", *code)
    image = ppc.Image(bytes(data), BASE, {".text": (BASE, 0x800)})
    layout = replace(
        iwload.LOAD_LAYOUTS["cod2"],
        code_sha256=hashlib.sha256(bytes(data[:0x800])).hexdigest(),
        list_loader=BASE,
        list_pointer=LIST_POINTER,
        stream_read=READ,
        add_asset=BASE + 0x110,
        copy=BASE + 0x120,
        error_print=BASE + 0x130,
        no_ops=(),
        skipped=(),
        cursor=BASE + 0x1100,
        block_cursors=BASE + 0x1110,
        current_block=BASE + 0x1120,
        block_table=BASE + 0x1130,
    )
    return image, layout


def fake_zone(extra: bytes = b"") -> SimpleNamespace:
    header = struct.pack(">6I", 0, 0, 0, 0, 2, 0xFFFFFFFF)
    assets = struct.pack(">4I", 7, 0x10000040, 8, 0x10000080)
    return SimpleNamespace(d=header + assets + extra)


class IwLoadTest(unittest.TestCase):
    def test_the_list_and_where_bytes_came_from(self) -> None:
        image, layout = fake_image()
        loaded = iwload.load(image, fake_zone(), layout)
        self.assertEqual(loaded.assets, [(7, 0x10000040), (8, 0x10000080)])
        self.assertEqual(loaded.stream_end, 0x28)
        self.assertEqual(loaded.stream_offset(iwload.BLOCK_BASE + 0x1C), 0x1C)
        self.assertIsNone(loaded.stream_offset(iwload.BLOCK_BASE + 0x28))

    def test_a_zone_the_loader_does_not_finish(self) -> None:
        image, layout = fake_image()
        with self.assertRaisesRegex(ValueError, "stopped at 0x28"):
            iwload.load(image, fake_zone(b"\0" * 4), layout)

    def test_another_build_is_refused(self) -> None:
        image, layout = fake_image()
        with self.assertRaisesRegex(ValueError, "not the build"):
            iwload.load(image, fake_zone(), replace(layout, code_sha256="0" * 64))


@unittest.skipUnless(
    os.environ.get("REA_COD2_XEX") and os.environ.get("REA_COD2_MAP_ZONE"),
    "set REA_COD2_XEX and REA_COD2_MAP_ZONE",
)
class RealZoneTest(unittest.TestCase):
    def test_a_map_zone_loads_to_its_end(self) -> None:
        from rea_suite import iwzone

        image = ppc.load(Path(os.environ["REA_COD2_XEX"]).read_bytes())
        zone = iwzone.open_zone(Path(os.environ["REA_COD2_MAP_ZONE"]), iwzone.LAYOUTS["cod2"])
        loaded = iwload.load(image, zone, iwload.LOAD_LAYOUTS["cod2"])
        self.assertEqual(loaded.stream_end, len(zone.d))
        self.assertEqual(sum(t == 8 for t, _ in loaded.assets), 1)


if __name__ == "__main__":
    unittest.main()
