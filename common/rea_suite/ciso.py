"""CSO and ZSO (.cso, .zso): a PSP or PS2 disc image compressed block by block, read in Python.
`rea-suite disc convert` writes the ISO back.

The format (maxcso's README_CSO.md and README_ZSO.md, ISC): a 24-byte little-endian header
("CISO" or "ZISO", header size, the ISO's size, the block size, a version, an index shift),
then one 32-bit index entry per block and one more. An entry's low 31 bits, shifted left by
the index shift, give where the block starts; the next entry gives where it ends, so a block
may have filler bytes after it.

  CISO version 0 or 1   top bit set: stored; else raw deflate
  ZISO                  top bit set: stored; else an LZ4 block
  CISO version 2        as long as a block or longer: stored; else top bit set: LZ4, else deflate

LZ4 is the suite's own reader (lz4block.py), pure Python: a ZSO of a PS2 DVD takes minutes.
`rea-suite psp` reads a UMD's files through the same class.
"""

from __future__ import annotations

import struct
import zlib
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

from rea_suite import lz4block

HEADER = struct.Struct("<4sIQIBB2x")
STORED = 0x80000000
# A block is 2048 bytes in every file seen; maxcso allows up to 1 MiB.
MAX_BLOCK = 1024 * 1024
MAX_SHIFT = 16


class CisoError(ValueError):
    """Not a CSO or ZSO, or a damaged one."""


def is_ciso(head: bytes) -> bool:
    return head[:4] in (b"CISO", b"ZISO")


class Ciso:
    """One image, read from a file that is open (`Ciso.open(path)` opens it)."""

    def __init__(self, f: BinaryIO):
        self._f = f
        f.seek(0, 2)
        size = f.tell()
        f.seek(0)
        self._load(size)

    @classmethod
    def open(cls, path: Path) -> Ciso:
        f = path.open("rb")
        try:
            return cls(f)
        except BaseException:
            f.close()
            raise

    def _load(self, file_size: int) -> None:
        head = self._f.read(HEADER.size)
        if len(head) != HEADER.size or not is_ciso(head):
            raise CisoError("not a CSO or ZSO (no CISO or ZISO magic)")
        magic, _, self.size, self.block, self.version, self.shift = HEADER.unpack(head)
        self.lz4 = magic == b"ZISO"
        if self.version > 2 or (self.lz4 and self.version == 2):
            raise CisoError(f"version {self.version} is not one this reader knows")
        if not 0 < self.block <= MAX_BLOCK or self.shift > MAX_SHIFT:
            raise CisoError(f"block size {self.block} or index shift {self.shift} out of range")
        self.blocks = -(-self.size // self.block)
        if HEADER.size + 4 * (self.blocks + 1) > file_size:
            raise CisoError("the index is longer than the file")
        table = self._f.read(4 * (self.blocks + 1))
        self._index = struct.unpack(f"<{self.blocks + 1}I", table)
        self._file_size = file_size

    @property
    def format(self) -> str:
        return "ZSO" if self.lz4 else f"CSO version {self.version}"

    def _span(self, number: int) -> tuple[int, int]:
        start = (self._index[number] & ~STORED) << self.shift
        end = (self._index[number + 1] & ~STORED) << self.shift
        if not start < end <= self._file_size:
            raise CisoError(f"block {number} lies outside the file")
        return start, end - start

    def read_block(self, number: int) -> bytes:
        want = min(self.block, self.size - number * self.block)
        start, length = self._span(number)
        flagged = bool(self._index[number] & STORED)
        if self.version == 2:
            stored, lz4 = length >= self.block, flagged
        else:
            stored, lz4 = flagged, self.lz4
        self._f.seek(start)
        packed = self._f.read(want if stored else length)
        try:
            if stored:
                data = packed
            elif lz4:
                data = lz4block.unpack(packed, want, padded=True)
            else:
                data = zlib.decompressobj(-15).decompress(packed, want)
        except (zlib.error, ValueError) as exc:
            raise CisoError(f"block {number}: {exc}") from None
        if len(data) != want:
            raise CisoError(f"block {number} is {len(data)} bytes, expected {want}")
        return data

    def all_blocks(self) -> Iterator[bytes]:
        """The ISO's bytes, a block at a time."""
        for number in range(self.blocks):
            yield self.read_block(number)

    def read(self, offset: int, size: int) -> bytes:
        """`size` bytes of the ISO at `offset`, for a reader of the file system in it."""
        if offset < 0 or offset + size > self.size:
            raise CisoError(f"0x{offset:x}+0x{size:x} lies outside the image")
        out = bytearray()
        while size:
            number, skip = divmod(offset, self.block)
            piece = self.read_block(number)[skip : skip + size]
            out += piece
            offset += len(piece)
            size -= len(piece)
        return bytes(out)

    def describe(self) -> dict:
        return {
            "format": self.format,
            "iso_bytes": self.size,
            "block_bytes": self.block,
            "blocks": self.blocks,
            "index_shift": self.shift,
            "packed_bytes": self._file_size,
        }

    def close(self) -> None:
        self._f.close()
