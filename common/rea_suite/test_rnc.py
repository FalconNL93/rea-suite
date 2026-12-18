"""RNC unpacking on streams packed here: both methods, every command of method 2, the CRCs of
the header, and what a damaged file gives. Theme Park's own files are the real check (rnc.py)."""

from __future__ import annotations

import struct
import unittest

from rea_suite import rnc

# Literal bytes, then a match (distance, length). The last run of a block has no match.
Run = tuple[bytes, tuple[int, int] | None]
EVEN = [4] * 16  # every symbol a 4-bit code
UNEVEN = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 15]


def with_header(method: int, packed: bytes, plain: bytes, blocks: int = 1) -> bytes:
    head = struct.pack(">IIHHBB", len(plain), len(packed), rnc.crc16(plain), rnc.crc16(packed), 0, blocks)  # fmt: skip
    return b"RNC" + bytes([method]) + head + packed


class WordWriter:
    """Method 1's stream: a 16-bit word gets its place when its first bit is written."""

    def __init__(self) -> None:
        self.out, self.word, self.used = bytearray(), 0, 16

    def bits(self, value: int, count: int) -> None:
        for shift in range(count):
            if self.used == 16:
                self.word, self.used = len(self.out), 0
                self.out += b"\0\0"
            if value >> shift & 1:
                self.out[self.word + self.used // 8] |= 1 << self.used % 8
            self.used += 1

    def table(self, lengths: list[int]) -> dict[int, tuple[int, int]]:
        """Write a code table; symbol -> (code as written, bits)."""
        self.bits(len(lengths), 5)
        codes, code = {}, 0
        for length in lengths:
            self.bits(length, 4)
        for length in range(1, 17):
            for symbol, symbol_length in enumerate(lengths):
                if symbol_length == length:
                    codes[symbol] = (int(f"{code:0{length}b}"[::-1], 2), length)
                    code += 1
            code <<= 1
        return codes

    def value(self, codes: dict[int, tuple[int, int]], value: int) -> None:
        symbol = value if value < 2 else value.bit_length()
        self.bits(*codes[symbol])
        if symbol >= 2:
            self.bits(value - (1 << (symbol - 1)), symbol - 1)


def pack_1(blocks: list[list[Run]], lengths: list[int] = EVEN) -> bytes:
    writer = WordWriter()
    writer.bits(0, 2)
    for runs in blocks:
        literals, distances, sizes = (writer.table(lengths) for _ in range(3))
        writer.bits(len(runs), 16)
        for literal, match in runs:
            writer.value(literals, len(literal))
            writer.out += literal
            if match:
                writer.value(distances, match[0] - 1)
                writer.value(sizes, match[1] - 2)
    return bytes(writer.out)


class ByteWriter:
    """Method 2's stream: a byte of bits gets its place when its first bit is written."""

    def __init__(self) -> None:
        self.out, self.byte, self.used = bytearray(), 0, 8

    def bits(self, *values: int) -> None:
        for value in values:
            if self.used == 8:
                self.byte, self.used = len(self.out), 0
                self.out.append(0)
            self.out[self.byte] |= value << (7 - self.used)
            self.used += 1

    def distance(self, distance: int) -> None:
        high, low = divmod(distance - 1, 256)
        if high == 1:
            self.bits(1, 1, 0)
        elif high in (2, 3):
            self.bits(1, 0, 0, high - 2)
        elif 4 <= high < 8:
            self.bits(1, (high - 4) >> 1, 1, high & 1, 1)
        elif high >= 8:
            self.bits(1, (high // 2 - 4) >> 1, 1, high // 2 & 1, 0, high & 1)
        else:
            self.bits(0)
        self.out.append(low)

    def match(self, distance: int, length: int) -> None:
        if length == 2:
            self.bits(1, 1, 0)
            self.out.append(distance - 1)
            return
        if length == 3:
            self.bits(1, 1, 1, 0)
        elif length < 6:
            self.bits(1, 0, length - 4, 0)
        elif length < 9:
            self.bits(1, 0, length // 8, 1, length & 1)
        else:
            self.bits(1, 1, 1, 1)
            self.out.append(length - 8)
        self.distance(distance)

    def literals(self, data: bytes) -> None:
        """One byte at a time, or a run when the length is one a run can have (12, 16 to 72)."""
        if len(data) % 4 == 0 and 12 <= len(data) <= 72:
            count = len(data) // 4 - 3
            self.bits(1, 0, 1, 1, 1, *(count >> shift & 1 for shift in (3, 2, 1, 0)))
            self.out += data
            return
        for byte in data:
            self.bits(0)
            self.out.append(byte)


def pack_2(blocks: list[list[Run]]) -> bytes:
    writer = ByteWriter()
    writer.bits(0, 0)
    for number, runs in enumerate(blocks):
        for literal, match in runs:
            writer.literals(literal)
            if match:
                writer.match(*match)
        writer.bits(1, 1, 1, 1)
        writer.out.append(0)
        writer.bits(int(number < len(blocks) - 1))
    return bytes(writer.out)


def plain_of(blocks: list[list[Run]]) -> bytes:
    out = bytearray()
    for runs in blocks:
        for literal, match in runs:
            out += literal
            for _ in range(match[1] if match else 0):
                out.append(out[-match[0]])
    return bytes(out)


FILLER = bytes(range(256)) * 16  # far enough back for every distance class
BLOCKS: list[list[Run]] = [
    [
        (b"abcabc", (3, 2)),
        (b"-", (1, 3)),
        (b"xy", (2, 4)),
        (b"", (6, 5)),
        (b"!", (8, 6)),
        (b"", None),
    ],
    [(b"1234567", (7, 7)), (b"", (4, 8)), (b"q", (9, 9)), (b"w" * 12, (3, 263)), (b"e" * 72, None)],
    [
        (FILLER[:255], (200, 40)),
        (FILLER[255:], (0x101, 3)),
        (b"a", (0x250, 4)),
        (b"b", (0x333, 5)),
        (b"", None),
    ],
    [
        (b"c", (0x47F, 9)),
        (b"d", (0x700, 6)),
        (b"e", (0x800, 7)),
        (b"f", (0xFFF, 8)),
        (b"g", (0x1000, 20)),
        (b"end", None),
    ],
]


class RncTest(unittest.TestCase):
    def test_crc_is_crc16_arc(self) -> None:
        self.assertEqual(rnc.crc16(b"123456789"), 0xBB3D)

    def test_method_1_unpacks_literals_and_matches_over_blocks(self) -> None:
        plain = plain_of(BLOCKS)
        for lengths in (EVEN, UNEVEN):
            packed = with_header(1, pack_1(BLOCKS, lengths), plain, len(BLOCKS))
            self.assertEqual(rnc.unpack(packed), plain)
            self.assertEqual(rnc.header(packed).blocks, len(BLOCKS))

    def test_method_2_unpacks_every_command_and_distance_class(self) -> None:
        plain = plain_of(BLOCKS)
        self.assertEqual(rnc.unpack(with_header(2, pack_2(BLOCKS), plain, len(BLOCKS))), plain)

    def test_a_last_word_of_one_byte_is_read(self) -> None:
        self.assertEqual(rnc._WordBits(b"\x05").bits(3), 5)
        with self.assertRaisesRegex(rnc.RncError, "ends too early"):
            rnc._WordBits(b"").bits(1)

    def test_load_leaves_a_plain_file_alone(self) -> None:
        self.assertEqual(rnc.load(b"plain bytes, longer than a header"), b"plain bytes, longer than a header")  # fmt: skip
        plain = plain_of(BLOCKS[:1])
        self.assertEqual(rnc.load(with_header(1, pack_1(BLOCKS[:1]), plain)), plain)

    def test_a_damaged_file_is_refused_with_the_reason(self) -> None:
        plain = plain_of(BLOCKS[:1])
        good = with_header(2, pack_2(BLOCKS[:1]), plain)
        flipped = bytearray(good)
        flipped[-3] ^= 0x10
        wrong_plain_crc = bytearray(good)
        wrong_plain_crc[12] ^= 0xFF
        for data, message in (
            (b"PACK" + good[4:], "does not start with 'RNC'"),
            (b"RNC\x03" + good[4:], "method 3 is not supported"),
            (bytes(flipped), "CRC of the packed data"),
            (bytes(wrong_plain_crc), "CRC of the plain data"),
            (good[:-4], "ends 4 bytes too early"),
        ):
            with self.assertRaisesRegex(rnc.RncError, message):
                rnc.unpack(data)
        self.assertEqual(rnc.unpack(bytes(wrong_plain_crc), verify=False), plain)

    def test_a_match_before_the_start_is_refused(self) -> None:
        for method, pack in ((1, pack_1), (2, pack_2)):
            packed = pack([[(b"ab", (5, 3)), (b"", None)]])
            with self.assertRaisesRegex(rnc.RncError, "before the plain data"):
                rnc.unpack(with_header(method, packed, b"abxxx"))


if __name__ == "__main__":
    unittest.main()
