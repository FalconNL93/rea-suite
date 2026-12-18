"""ECM (.ecm, usually .bin.ecm): a CD image with the predictable bytes of its sectors left out,
decoded in Python. `rea-suite disc convert` writes the image back.

The format (Neill Corlett's ECM, version 1; this reader is written from its description, not
from its GPL code): "ECM\\0", then records. A record starts with a number in 1 to 5 bytes: the
first byte holds the type in bits 0 to 1 and the low 5 bits of the count in bits 2 to 6, each
later byte 7 bits more, bit 7 saying another byte follows. The count is one less than the
number of items; 0xFFFFFFFF ends the records. After the end come 4 bytes: the EDC (cdsector.py)
of everything decoded, low byte first.

  type 0   count bytes, as they are
  type 1   count Mode 1 sectors: 3 address bytes and 2048 data bytes each, written as 2352
  type 2   count Mode 2 form 1 sectors: subheader 4 and data 2048 each, written as 2336
  type 3   count Mode 2 form 2 sectors: subheader 4 and data 2324 each, written as 2336

A Mode 2 sector is written without its sync and header (16 bytes): the encoder left those in
as type 0 bytes. The sector codes are computed again here in Python, which takes about two and
a half minutes for a full CD.
"""

from __future__ import annotations

from typing import BinaryIO

from rea_suite import cdsector

MAGIC = b"ECM\x00"
END = 0xFFFFFFFF
# What a record of each sector type keeps per sector: address bytes, then body bytes.
KEPT = {
    cdsector.MODE1: (3, 2048),
    cdsector.MODE2_FORM1: (0, 4 + 2048),
    cdsector.MODE2_FORM2: (0, 4 + 2324),
}
COPY = 1024 * 1024


class EcmError(ValueError):
    """Not an ECM file, a damaged one, or one that ends early."""


def _take(source: BinaryIO, size: int) -> bytes:
    data = source.read(size)
    if len(data) != size:
        raise EcmError("the ECM file ends in the middle of a record")
    return data


def _record(source: BinaryIO) -> tuple[int, int]:
    """A record's type and its count field (END for the last one)."""
    byte = _take(source, 1)[0]
    kind, count, shift = byte & 3, (byte >> 2) & 0x1F, 5
    while byte & 0x80:
        if shift > 26:
            raise EcmError("a record's count is longer than 5 bytes")
        byte = _take(source, 1)[0]
        count |= (byte & 0x7F) << shift
        shift += 7
    return kind, count & 0xFFFFFFFF


def records(source: BinaryIO) -> list[tuple[int, int]]:
    """Every record's type and item count, read without decoding (for `disc info`)."""
    if source.read(4) != MAGIC:
        raise EcmError("not an ECM file (no ECM magic)")
    found = []
    while True:
        kind, count = _record(source)
        if count == END:
            return found
        count += 1
        found.append((kind, count))
        size = count if kind == 0 else count * sum(KEPT[kind])
        source.seek(size, 1)


def decoded_size(found: list[tuple[int, int]]) -> int:
    widths = {0: 1, cdsector.MODE1: 2352, cdsector.MODE2_FORM1: 2336, cdsector.MODE2_FORM2: 2336}
    return sum(count * widths[kind] for kind, count in found)


def unpack(source: BinaryIO, target: BinaryIO) -> int:
    """Writes the image; returns its size. EcmError when the file's own check does not hold."""
    if source.read(4) != MAGIC:
        raise EcmError("not an ECM file (no ECM magic)")
    check = written = 0
    while True:
        kind, count = _record(source)
        if count == END:
            break
        count += 1
        if kind == 0:
            while count:
                chunk = _take(source, min(count, COPY))
                check = cdsector.edc(chunk, check)
                target.write(chunk)
                count -= len(chunk)
                written += len(chunk)
            continue
        address, body = KEPT[kind]
        for _ in range(count):
            sector = cdsector.build(kind, _take(source, address), _take(source, body))
            piece = sector if kind == cdsector.MODE1 else sector[16:]
            check = cdsector.edc(piece, check)
            target.write(piece)
            written += len(piece)
    if int.from_bytes(_take(source, 4), "little") != check:
        raise EcmError("the decoded image does not match the ECM file's check value")
    return written
