"""XEX delta patches: the records (zeros, copies, LZX streams against the old bytes) on data built here,
and, opt-in, a real title update: REA_XBOX360_PATCH_SAMPLE=<base.xex>:<patch.xexp> (read-only)."""

from __future__ import annotations

import os
import struct
import unittest
from pathlib import Path

from rea_suite import test_lzx, xexpatch


def record(old: int, new: int, length: int, packed: bytes | int) -> bytes:
    if isinstance(packed, int):
        return struct.pack(">IIHH", old, new, length, packed)
    return struct.pack(">IIHH", old, new, length, len(packed)) + packed


class Records(unittest.TestCase):
    def test_zero_copy_and_lzx(self):
        target = bytearray(b"ABCDEFGH" + bytes(8) + b"stuvwxyz")
        stream = test_lzx.verbatim(
            [("slot3", 3), ("lit", ord("!"))]
        )  # repeats the old data's last byte
        blob = (
            record(0, 16, 4, 0)
            + record(0, 8, 4, 1)
            + record(4, 12, 4, stream)
            + record(0, 0, 0, 0)
            + record(0, 0, 9, 0)
        )
        n = xexpatch._records(blob, 0, len(blob), 15, target)
        self.assertEqual(n, 3)
        self.assertEqual(bytes(target), b"ABCDEFGHABCDHHH!" + bytes(4) + b"wxyz")

    def test_out_of_range(self):
        with self.assertRaises(xexpatch.XexPatchError):
            xexpatch._records(record(0, 30, 8, 0), 0, 12, 15, bytearray(16))

    def test_the_base_may_be_stored_in_any_of_the_three_ways(self):
        from rea_suite.test_xex import make_xex, memory_image

        for compression in (1, 2):
            with self.subTest(compression=compression):
                image, _ = xexpatch._base_image(make_xex(compression))
                self.assertEqual(image, memory_image())
        with self.assertRaisesRegex(xexpatch.XexPatchError, "not a delta patch"):
            xexpatch._base_image(make_xex(3))

    def test_not_a_patch(self):
        with self.assertRaises(xexpatch.XexPatchError):
            xexpatch.apply(b"XEX2" + bytes(60), b"MZ" + bytes(60))


@unittest.skipUnless(
    os.environ.get("REA_XBOX360_PATCH_SAMPLE"),
    "set REA_XBOX360_PATCH_SAMPLE=<base.xex>:<patch.xexp>",
)
class RealPatch(unittest.TestCase):
    def test_apply(self):
        base, patch = os.environ["REA_XBOX360_PATCH_SAMPLE"].rsplit(":", 1)
        result = xexpatch.apply(Path(base).read_bytes(), Path(patch).read_bytes())
        self.assertEqual(result.image[:2], b"MZ")
        self.assertTrue(any("SHA-1 checked" in c for c in result.checks))
        self.assertTrue(any("key matches" in c for c in result.checks))


if __name__ == "__main__":
    unittest.main()
