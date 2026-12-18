"""Rob Northen Compression (RNC ProPack), methods 1 and 2: the packer of many DOS, Amiga and
console games of the 1990s (Bullfrog's among them). Unpack only.

  header(data) -> Header      the 18 bytes in front of the packed data
  unpack(data) -> bytes       the plain data, both CRCs of the header checked
  load(data) -> bytes         unpack(data) for a packed file, the data itself for any other

The file: "RNC", the method (1 or 2), then big-endian: the plain size (4 bytes), the packed size
(4), the CRC of the plain data (2), the CRC of the packed data (2), the leeway (1: the bytes an
unpack in place needs between the two) and the number of blocks (1). The CRC is CRC-16/ARC.

Method 1 is LZ77 with Huffman codes. The bits come from 16-bit little-endian words, lowest bit
first, and a word is read only when its first bit is needed, so the literal bytes lie between the
words. A block holds three code tables (literal run lengths, match distances, match lengths) and
a 16-bit count of runs. Method 2 has no tables: its bits come from single bytes, highest bit
first, and fixed bit patterns give the commands.

Written from the public descriptions of the format (the MultimediaWiki page "RNC ProPack",
libsyndicate's documentation); CorsixTH's decoder (MIT) is the one to compare with. Method 1 is
checked on Theme Park's own files, method 2 only on streams the tests pack themselves.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

MAGIC = b"RNC"
HEADER_SIZE = 18
METHODS = (1, 2)


class RncError(ValueError):
    """The data is not an RNC file this module reads, or it is damaged."""


@dataclass(frozen=True)
class Header:
    method: int
    unpacked_size: int
    packed_size: int
    unpacked_crc: int
    packed_crc: int
    leeway: int
    blocks: int


def _crc_table() -> list[int]:
    table = []
    for value in range(256):
        for _ in range(8):
            value = (value >> 1) ^ 0xA001 if value & 1 else value >> 1
        table.append(value)
    return table


_CRC = _crc_table()


def crc16(data: bytes) -> int:
    """CRC-16/ARC (polynomial 0x8005 reflected, start 0), as the RNC header stores it."""
    crc = 0
    for byte in data:
        crc = (crc >> 8) ^ _CRC[(crc ^ byte) & 0xFF]
    return crc


def is_packed(data: bytes) -> bool:
    return len(data) >= HEADER_SIZE and data[:3] == MAGIC and data[3] in METHODS


def header(data: bytes) -> Header:
    if len(data) < HEADER_SIZE or data[:3] != MAGIC:
        raise RncError("not an RNC file: it does not start with 'RNC'")
    fields = Header(data[3], *struct.unpack_from(">IIHHBB", data, 4))
    if fields.method not in METHODS:
        raise RncError(f"RNC method {fields.method} is not supported (1 and 2 are)")
    return fields


class _Input:
    """The packed bytes with a position; reading past the end is an error, not zeros."""

    def __init__(self, data: bytes) -> None:
        self.data, self.pos = data, 0

    def byte(self) -> int:
        if self.pos >= len(self.data):
            raise RncError("the packed data ends too early")
        self.pos += 1
        return self.data[self.pos - 1]

    def raw(self, count: int) -> bytes:
        if self.pos + count > len(self.data):
            raise RncError("the packed data ends too early")
        self.pos += count
        return self.data[self.pos - count : self.pos]


class _WordBits(_Input):
    """Method 1's bits: 16-bit little-endian words, lowest bit first, a word read when needed.
    The packer drops the high byte of the last word when it holds no bit, so one byte is a word."""

    buffer = count = 0

    def bits(self, wanted: int) -> int:
        while self.count < wanted:
            self.buffer |= int.from_bytes(self.raw(min(2, len(self.data) - self.pos) or 2), "little") << self.count  # fmt: skip
            self.count += 16
        value = self.buffer & ((1 << wanted) - 1)
        self.buffer >>= wanted
        self.count -= wanted
        return value


class _ByteBits(_Input):
    """Method 2's bits: single bytes, highest bit first, a byte read when needed."""

    buffer = count = 0

    def bit(self) -> int:
        if not self.count:
            self.buffer, self.count = self.byte(), 8
        self.count -= 1
        return (self.buffer >> self.count) & 1


def _copy(out: bytearray, distance: int, length: int) -> None:
    """A match: `length` bytes from `distance` back, byte by byte (it may overlap itself)."""
    if distance > len(out):
        raise RncError("a match starts before the plain data")
    for _ in range(length):
        out.append(out[-distance])


def _read_codes(stream: _WordBits) -> dict[tuple[int, int], int]:
    """A code table: (bits, code as it is read, lowest bit first) -> symbol. The file gives a
    length per symbol; the codes are canonical, shorter first, in symbol order."""
    lengths = [stream.bits(4) for _ in range(stream.bits(5))]
    codes, code = {}, 0
    for length in range(1, 17):
        for symbol, symbol_length in enumerate(lengths):
            if symbol_length == length:
                mirrored = int(f"{code:0{length}b}"[::-1], 2)
                codes[length, mirrored] = symbol
                code += 1
        code <<= 1
    return codes


def _read_value(stream: _WordBits, codes: dict[tuple[int, int], int]) -> int:
    """A coded number: symbols 0 and 1 are the number, symbol n >= 2 has n - 1 more bits."""
    code = 0
    for length in range(1, 17):
        code |= stream.bits(1) << (length - 1)
        if (length, code) in codes:
            symbol = codes[length, code]
            return symbol if symbol < 2 else (1 << (symbol - 1)) | stream.bits(symbol - 1)
    raise RncError("a code that is in no table")


def _unpack_1(packed: bytes, size: int) -> bytearray:
    stream, out = _WordBits(packed), bytearray()
    stream.bits(2)  # two flag bits (locked, key) that a plain file leaves 0
    while len(out) < size:
        literals, distances, lengths = (_read_codes(stream) for _ in range(3))
        runs = stream.bits(16)
        for run in range(runs):
            out += stream.raw(_read_value(stream, literals))
            if run < runs - 1:
                distance = _read_value(stream, distances) + 1
                _copy(out, distance, _read_value(stream, lengths) + 2)
        if not runs:
            raise RncError("a block without data")
    return out


def _distance_2(stream: _ByteBits) -> int:
    """Method 2's match distance: up to four bits give the high byte, a whole byte the low."""
    high = 0
    if stream.bit():
        high = stream.bit()
        if stream.bit():
            high = high * 2 + 4 + stream.bit()
            if not stream.bit():
                high = high * 2 + stream.bit()
        elif not high:
            high = 2 + stream.bit()
    return (high << 8) + stream.byte() + 1


def _unpack_2(packed: bytes, size: int) -> bytearray:
    stream, out = _ByteBits(packed), bytearray()
    stream.bit(), stream.bit()  # the same two flag bits as method 1
    while True:
        if not stream.bit():  # 0: one literal byte
            out.append(stream.byte())
        elif not stream.bit():  # 10: a match of 4 to 8 bytes, or a run of literal bytes
            length = 4 + stream.bit()
            if stream.bit():
                length = (length - 1) * 2 + stream.bit()
            if length == 9:
                out += stream.raw((sum(stream.bit() << shift for shift in (3, 2, 1, 0)) + 3) * 4)
            else:
                _copy(out, _distance_2(stream), length)
        elif not stream.bit():  # 110: two bytes from at most 256 back
            _copy(out, stream.byte() + 1, 2)
        elif not stream.bit():  # 1110: three bytes
            _copy(out, _distance_2(stream), 3)
        elif length := stream.byte():  # 1111: 9 to 263 bytes
            _copy(out, _distance_2(stream), length + 8)
        elif not stream.bit():  # 1111 with length 0 ends a block; a 0 bit then ends the data
            return out
        if len(out) > size:
            raise RncError("more plain data than the header gives")


def unpack(data: bytes, verify: bool = True) -> bytes:
    """The plain data of an RNC file. `verify` checks both CRCs of the header."""
    fields = header(data)
    packed = data[HEADER_SIZE : HEADER_SIZE + fields.packed_size]
    if len(packed) < fields.packed_size:
        raise RncError(f"the file ends {fields.packed_size - len(packed)} bytes too early")
    if verify and crc16(packed) != fields.packed_crc:
        raise RncError("the CRC of the packed data is wrong: the file is damaged")
    out = (_unpack_1 if fields.method == 1 else _unpack_2)(packed, fields.unpacked_size)
    if len(out) != fields.unpacked_size:
        raise RncError(f"unpacked {len(out)} bytes where the header gives {fields.unpacked_size}")
    if verify and crc16(out) != fields.unpacked_crc:
        raise RncError("the CRC of the plain data is wrong")
    return bytes(out)


def load(data: bytes) -> bytes:
    """A game file as the game sees it: unpacked when it is RNC, as it is otherwise."""
    return unpack(data) if is_packed(data) else data
