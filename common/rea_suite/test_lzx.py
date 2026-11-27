"""LZX: streams built here by a small encoder (uncompressed blocks, verbatim blocks through the pretree,
matches into a reference window, malformed input), and, opt-in, libmspack's LZX test cabinets against
cabextract's output: REA_LZX_CAB_DIR=<libmspack>/test/test_files/cabd."""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from rea_suite import lzx


class BitWriter:
    """16-bit little-endian words filled from the top bit, as LZX reads them."""

    def __init__(self):
        self.words: list[int] = []
        self.cur = 0
        self.n = 0
        self.raw = bytearray()

    def bits(self, value: int, count: int) -> None:
        for i in range(count - 1, -1, -1):
            self.cur = (self.cur << 1) | ((value >> i) & 1)
            self.n += 1
            if self.n == 16:
                self.words.append(self.cur)
                self.cur = self.n = 0

    def flush(self) -> None:
        if self.n:
            self.bits(0, 16 - self.n)

    def data(self) -> bytes:
        self.flush()
        return b"".join(struct.pack("<H", w) for w in self.words) + bytes(self.raw)


def canonical(lengths: list[int]) -> dict[int, tuple[int, int]]:
    """symbol -> (code, length), as the decoder assigns them."""
    codes, code = {}, 0
    for n in range(1, 17):
        for s, m in enumerate(lengths):
            if m == n:
                codes[s] = (code, n)
                code += 1
        code <<= 1
    return codes


def send_lengths(w: BitWriter, lengths: list[int]) -> None:
    """One pretree (every symbol 5 bits), then each length as a delta from 0."""
    pre = [5] * 20
    for x in pre:
        w.bits(x, 4)
    codes = canonical(pre)
    for value in lengths:
        z = (0 - value) % 17
        w.bits(*codes[z])


def verbatim(symbols: list[tuple[str, int]], window_bits: int = 15) -> bytes:
    """A stream of one verbatim block. symbols: ("lit", byte) or ("slot3", match length 2..9),
    a match at offset 1."""
    out_len = sum(1 if k == "lit" else v for k, v in symbols)
    main_size = 256 + lzx.POSITION_SLOTS[window_bits] * 8
    main = [0] * main_size
    for b in range(256):
        main[b] = 9
    for length in range(2, 10):
        main[256 + (3 << 3) + (length - 2)] = 9
    w = BitWriter()
    w.bits(0, 1)  # no Intel E8 header
    w.bits(1, 3)
    w.bits(out_len >> 8, 16)
    w.bits(out_len & 0xFF, 8)
    send_lengths(w, main[:256])
    send_lengths(w, main[256:])
    send_lengths(w, [0] * lzx.LENGTH_SIZE)
    codes = canonical(main)
    for kind, v in symbols:
        w.bits(*codes[v if kind == "lit" else 256 + (3 << 3) + (v - 2)])
    return w.data()


def uncompressed(payload: bytes, r: tuple[int, int, int] = (1, 1, 1)) -> bytes:
    w = BitWriter()
    w.bits(0, 1)
    w.bits(3, 3)
    w.bits(len(payload) >> 8, 16)
    w.bits(len(payload) & 0xFF, 8)
    w.flush()  # align: the decoder drops the rest of the word
    data = w.data() + struct.pack("<3I", *r) + payload
    return data + (b"\0" if len(payload) & 1 else b"")


class Streams(unittest.TestCase):
    def test_uncompressed_block(self):
        for payload in (b"hello, world", b"odd!!", bytes(range(256)) * 3):
            with self.subTest(n=len(payload)):
                self.assertEqual(lzx.decompress(uncompressed(payload), 15, len(payload)), payload)

    def test_verbatim_literals_and_matches(self):
        symbols = [("lit", ord(c)) for c in "abc"] + [("slot3", 5)] + [("lit", ord("z"))]
        self.assertEqual(lzx.decompress(verbatim(symbols), 15, 9), b"abccccccz")

    def test_reference_window(self):
        # A repeated-offset match (R0 = 1) at position 0 copies from the reference's last byte.
        symbols = [("slot3", 4), ("lit", ord("!"))]
        self.assertEqual(lzx.decompress(verbatim(symbols), 15, 5, reference=b"xyQ"), b"QQQQ!")
        with self.assertRaises(lzx.LzxError):
            lzx.decompress(verbatim(symbols), 15, 5)

    def test_malformed(self):
        with self.assertRaises(lzx.LzxError):
            lzx.decompress(bytes(8), 15, 10)  # block type 0
        with self.assertRaises(lzx.LzxError):
            lzx.decompress(uncompressed(b"abcdef")[:-3], 15, 6)
        with self.assertRaises(lzx.LzxError):
            lzx.decompress(b"", 14, 1)
        with self.assertRaises(lzx.LzxError):
            lzx.decompress(verbatim([("lit", 1)]), 15, 1, reference=bytes(1 << 16))


@unittest.skipUnless(
    os.environ.get("REA_LZX_CAB_DIR") and shutil.which("cabextract"),
    "set REA_LZX_CAB_DIR to libmspack's test/test_files/cabd (needs cabextract)",
)
class LibmspackCabinets(unittest.TestCase):
    """Each LZX folder of libmspack's well-formed test cabinets equals cabextract's output."""

    def folders(self, b: bytes):
        coff = struct.unpack_from("<I", b, 16)[0]
        ncf, nfi, flags = struct.unpack_from("<HHH", b, 26)
        o, fr, dr = 36, 0, 0
        if flags & 4:
            hr, fr, dr = struct.unpack_from("<HBB", b, o)
            o += 4 + hr
        folders = []
        for _ in range(ncf):
            folders.append(struct.unpack_from("<IHH", b, o))
            o += 8 + fr
        files, o = [], coff
        for _ in range(nfi):
            size, uoff, ifold = struct.unpack_from("<IIH", b, o)
            end = b.index(b"\0", o + 16)
            files.append((b[o + 16 : end].decode("latin-1"), size, uoff, ifold))
            o = end + 1
        return folders, files, dr

    def test_cabinets(self):
        root = Path(os.environ["REA_LZX_CAB_DIR"])
        for name in ("normal_2files_2folders.cab", "mszip_lzx_qtm.cab"):
            b = (root / name).read_bytes()
            folders, files, dr = self.folders(b)
            with tempfile.TemporaryDirectory() as tmp:
                subprocess.run(["cabextract", "-q", "-d", tmp, str(root / name)], check=True)
                for i, (off, blocks, kind) in enumerate(folders):
                    if kind & 15 != 3:
                        continue
                    comp, total = b"", 0
                    for _ in range(blocks):
                        _, cb, ucb = struct.unpack_from("<IHH", b, off)
                        comp += b[off + 8 + dr : off + 8 + dr + cb]
                        total += ucb
                        off += 8 + dr + cb
                    got = lzx.decompress(comp, (kind >> 8) & 31, total)
                    for fname, size, uoff, ifold in files:
                        if ifold == i:
                            with self.subTest(cab=name, file=fname):
                                self.assertEqual(
                                    got[uoff : uoff + size], Path(tmp, fname).read_bytes()
                                )
        for name in ("lzx-premature-matches.cab", "lzx-main-tree-no-lengths.cab"):
            b = (root / name).read_bytes()
            folders, _, dr = self.folders(b)
            off, blocks, kind = folders[0]
            _, cb, ucb = struct.unpack_from("<IHH", b, off)
            with self.subTest(cab=name), self.assertRaises(lzx.LzxError):
                lzx.decompress(b[off + 8 + dr : off + 8 + dr + cb], (kind >> 8) & 31, ucb)


if __name__ == "__main__":
    unittest.main()
