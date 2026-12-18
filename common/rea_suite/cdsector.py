"""The error detection and correction codes of a raw CD-ROM sector (2352 bytes), computed in
Python: what an ECM file leaves out and its decoder puts back (ecm.py).

The layout is ECMA-130's (Mode 1) and the CD-ROM XA's (Mode 2, forms 1 and 2):

  Mode 1          sync 12, address 3, mode 1, data 2048, EDC 4, zero 8, ECC P 172, ECC Q 104
  Mode 2 form 1   sync 12, address 3, mode 1, subheader 4 twice, data 2048, EDC 4, P 172, Q 104
  Mode 2 form 2   sync 12, address 3, mode 1, subheader 4 twice, data 2324, EDC 4

The EDC is a 32-bit CRC (polynomial 0xD8018001, reflected, start 0), stored low byte first. The
ECC is two Reed-Solomon codes over GF(2^8) (polynomial 0x11D): P over 86 columns of 24 bytes, Q
over 52 diagonals of 43 bytes, both from byte 12 on. A Mode 2 sector's ECC is computed with the
address taken as zero.

The ECC of all columns is computed at once: a column set is one bytes value, XOR is done on
integers and the multiply by two is bytes.translate(). That is some 20 times faster than a loop
per byte, which matters for a disc of 330,000 sectors.
"""

from __future__ import annotations

from operator import itemgetter

SECTOR = 2352
SYNC = b"\x00" + b"\xff" * 10 + b"\x00"
MODE1, MODE2_FORM1, MODE2_FORM2 = 1, 2, 3


def _tables() -> tuple[bytes, bytes, list[int]]:
    """GF(2^8) times two, its inverse step, and the EDC's table."""
    double, back, edc = bytearray(256), bytearray(256), []
    for i in range(256):
        j = (i << 1) ^ (0x11D if i & 0x80 else 0)
        double[i] = j
        back[i ^ j] = i
        value = i
        for _ in range(8):
            value = (value >> 1) ^ (0xD8018001 if value & 1 else 0)
        edc.append(value)
    return bytes(double), bytes(back), edc


_DOUBLE, _BACK, _EDC = _tables()


def edc(data: bytes, start: int = 0) -> int:
    """The EDC of data, continued from `start` (the EDC of what came before)."""
    table, value = _EDC, start
    for byte in data:
        value = table[(value ^ byte) & 0xFF] ^ (value >> 8)
    return value


def _picks(major_count: int, minor_count: int, major_step: int, minor_step: int) -> list:
    """For each of the minor steps, the bytes of every code word that step reads."""
    size = major_count * minor_count
    rows = []
    for minor in range(minor_count):
        indexes = []
        for major in range(major_count):
            first = (major >> 1) * major_step + (major & 1)
            indexes.append((first + minor * minor_step) % size)
        rows.append(itemgetter(*indexes))
    return rows


_P = _picks(86, 24, 2, 86)
_Q = _picks(52, 43, 86, 88)


def _parity(source: bytes, picks: list, count: int) -> bytes:
    """One code's parity bytes: `count` code words, two bytes each, the first bytes first."""
    a = b = 0
    for pick in picks:
        column = int.from_bytes(bytes(pick(source)), "big")
        b ^= column
        a = int.from_bytes((a ^ column).to_bytes(count, "big").translate(_DOUBLE), "big")
    doubled = int.from_bytes(a.to_bytes(count, "big").translate(_DOUBLE), "big")
    first = (doubled ^ b).to_bytes(count, "big").translate(_BACK)
    second = (int.from_bytes(first, "big") ^ b).to_bytes(count, "big")
    return first + second


def ecc(sector: bytearray, zero_address: bool) -> None:
    """Writes P (at 0x81C) and Q (at 0x8C8) of a sector whose bytes before them are final."""
    address = bytes(sector[12:16])
    if zero_address:
        sector[12:16] = bytes(4)
    sector[0x81C:0x8C8] = _parity(sector[12:0x81C], _P, 86)
    sector[0x8C8:0x930] = _parity(sector[12:0x8C8], _Q, 52)
    sector[12:16] = address


def build(kind: int, address: bytes, body: bytes) -> bytes:
    """A whole sector from what is not predictable in it.

    Mode 1: the 3 address bytes and the 2048 data bytes. Mode 2: the subheader (4 bytes) and
    the data (2048 for form 1, 2324 for form 2); the address is not kept, so it is zero here.
    """
    sector = bytearray(SECTOR)
    sector[:12] = SYNC
    if kind == MODE1:
        sector[12:15] = address
        sector[15] = 1
        sector[16:0x810] = body
        sector[0x810:0x814] = edc(sector[:0x810]).to_bytes(4, "little")
        ecc(sector, zero_address=False)
        return bytes(sector)
    sector[15] = 2
    sector[16:20] = body[:4]
    sector[20 : 20 + len(body)] = body
    end = 0x818 if kind == MODE2_FORM1 else 0x92C
    sector[end : end + 4] = edc(sector[16:end]).to_bytes(4, "little")
    if kind == MODE2_FORM1:
        ecc(sector, zero_address=True)
    return bytes(sector)
