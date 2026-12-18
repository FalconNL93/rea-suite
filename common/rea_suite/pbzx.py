"""A pbzx stream, the Payload of a macOS installer package (.pkg) since OS X 10.10: unpacked to
the cpio archive it holds.

The layout, big-endian, as the public readers of it agree (no specification exists):

  "pbzx", u64 flags
  then, while the last flags read have bit 24 (0x01000000) set:
  u64 flags, u64 length, `length` bytes

A chunk is an XZ stream when it starts with XZ's magic (fd 37 7a 58 5a 00); else it is stored as
it is. The chunks' output, one after the other, is the cpio archive.
"""

from __future__ import annotations

import lzma
import struct
from collections.abc import Iterator
from typing import BinaryIO

MAGIC = b"pbzx"
MORE = 0x01000000
XZ = b"\xfd7zXZ\x00"
# Chunks are 16 MB in the packages seen; a larger claim is a damaged or crafted stream.
MAX_CHUNK = 256 * 1024 * 1024


class PbzxError(Exception):
    """A stream that is not pbzx, or stops short."""


class TooLarge(PbzxError):
    """The payload is larger than the caller allows."""


def _exact(file: BinaryIO, count: int) -> bytes:
    data = file.read(count)
    if len(data) != count:
        raise PbzxError("the stream stops in the middle of a chunk")
    return data


def chunks(file: BinaryIO) -> Iterator[bytes]:
    """The unpacked bytes of each chunk, in order."""
    if file.read(4) != MAGIC:
        raise PbzxError("not a pbzx stream")
    flags = struct.unpack(">Q", _exact(file, 8))[0]
    while flags & MORE:
        flags, length = struct.unpack(">QQ", _exact(file, 16))
        if length > MAX_CHUNK:
            raise PbzxError(f"a chunk of {length} bytes: more than {MAX_CHUNK}")
        data = _exact(file, length)
        if not data.startswith(XZ):
            yield data
            continue
        unpacker = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
        try:
            plain = unpacker.decompress(data, max_length=MAX_CHUNK)
        except lzma.LZMAError as exc:
            raise PbzxError(f"a chunk does not unpack: {exc}") from None
        if not unpacker.eof:
            raise PbzxError(f"a chunk unpacks to more than {MAX_CHUNK} bytes")
        yield plain


def unpack(source: BinaryIO, target: BinaryIO, budget: int) -> int:
    """Writes the cpio archive; returns its size. Stops with TooLarge past `budget` bytes."""
    written = 0
    for plain in chunks(source):
        written += len(plain)
        if written > budget:
            raise TooLarge(f"the payload is larger than the {budget} bytes allowed")
        target.write(plain)
    return written
