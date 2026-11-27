"""Xbox 360 XEX delta patches (`.xexp`, a title update's executables) applied to the base XEX's image.

  apply(base_xex, patch) -> Patched(header, image, checks)

A delta patch carries a descriptor (source and target versions, the base's image key wrapped with the
new one, the size of the new header and which part of the old header moves where) whose records patch
the header, and LZX-compressed patch data (AES-encrypted with the patch's key, which the new header's
key wraps) made of blocks, each holding the next block's size and SHA-1, whose records patch the image:
`{old address, new address, u16 length, u16 compressed length}`, compressed length 0 filling zeros,
1 copying from the old address, anything else an LZX stream decoded with the old bytes as its reference
window. The layout is Xenia's and XenonRecomp's (BSD and MIT; read for facts). Checked on Call of Duty 2's
Title Update #3: every patch block's SHA-1 holds, the base's key matches the patch's, and the result is a
PE image of the new header's size.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field

from rea_suite import lzx, xex

__all__ = ["Patched", "XexPatchError", "apply"]

DELTA_PATCH_DESCRIPTOR = 0x5FF
FILE_FORMAT_INFO = 0x3FF
PATCH_FLAGS = 0x10 | 0x20 | 0x40  # module patch, delta patch, full patch
DESCRIPTOR_HEAD = (
    0x4C  # size, two versions, digest, image key source, seven u32: then the first record
)


class XexPatchError(ValueError):
    pass


@dataclass
class Patched:
    header: bytes
    image: bytes
    target_version: int
    source_version: int
    checks: list[str] = field(default_factory=list)


def _u32(data: bytes, at: int) -> int:
    if at < 0 or at + 4 > len(data):
        raise XexPatchError(f"a read past the end at {at:#x}")
    return struct.unpack_from(">I", data, at)[0]


def _optional(data: bytes, key: int) -> int | None:
    for i in range(_u32(data, 0x14)):
        if _u32(data, 0x18 + 8 * i) == key:
            return _u32(data, 0x1C + 8 * i)
    return None


def _records(blob: bytes, at: int, end: int, window_bits: int, target: bytearray) -> int:
    """Apply delta records from blob[at:end] to target; the number applied."""
    count = 0
    while at + 12 <= end:
        old, new = _u32(blob, at), _u32(blob, at + 4)
        length, packed = struct.unpack_from(">HH", blob, at + 8)
        if old == new == length == packed == 0:
            break
        if new + length > len(target) or old + length > len(target):
            raise XexPatchError(f"a record outside the target at {new:#x}")
        if packed == 0:
            target[new : new + length] = bytes(length)
            at += 12
        elif packed == 1:
            target[new : new + length] = target[old : old + length]
            at += 12
        else:
            stream = blob[at + 12 : at + 12 + packed]
            if len(stream) < packed:
                raise XexPatchError("a record's stream runs past the patch")
            reference = bytes(target[old : old + length])
            try:
                target[new : new + length] = lzx.decompress(stream, window_bits, length, reference)
            except lzx.LzxError as e:
                raise XexPatchError(f"record at {at:#x}: {e}") from None
            at += 12 + packed
        count += 1
    return count


def _base_image(base: bytes) -> tuple[bytes, bytes]:
    """The base's decrypted, expanded image (no base rewrite) and its unwrapped AES key."""
    info = xex.parse(base)
    ffi = info["headers"].get("FILE_FORMAT_INFO")
    if not ffi or ffi["compression"] not in (0, 1):
        raise XexPatchError("the base must be an uncompressed or basic-compressed XEX")
    key = xex._aes(xex.RETAIL_KEY, bytes.fromhex(info["security"]["encrypted_aes_key"]), False)
    payload = base[int(info["pe_data_offset"], 16) :]
    payload = payload[: len(payload) // 16 * 16]
    plain = xex._aes(key, payload, True) if ffi["encryption"] else payload
    size = int(info["security"]["image_size"], 16)
    return xex.expand(
        xex.Reader(base), int(ffi["offset"], 16), ffi["compression"], plain, size
    ), key


def apply(base: bytes, patch: bytes) -> Patched:
    if base[:4] != b"XEX2" or patch[:4] != b"XEX2":
        raise XexPatchError("both files must be XEX2")
    if not _u32(patch, 4) & PATCH_FLAGS:
        raise XexPatchError("the patch's module flags say it is not a patch")
    desc = _optional(patch, DELTA_PATCH_DESCRIPTOR)
    ffi = _optional(patch, FILE_FORMAT_INFO)
    if desc is None or ffi is None:
        raise XexPatchError("no delta patch descriptor or file format info in the patch")
    encryption, compression = struct.unpack_from(">HH", patch, ffi + 4)
    if compression != 3:
        raise XexPatchError(f"compression {compression}: not a delta patch")
    window = _u32(patch, ffi + 8)
    window_bits = window.bit_length() - 1
    if window != 1 << window_bits:
        raise XexPatchError(f"window size {window:#x} is not a power of two")
    d_size, target_v, source_v = _u32(patch, desc), _u32(patch, desc + 4), _u32(patch, desc + 8)
    image_key_source = patch[desc + 0x20 : desc + 0x30]
    (target_headers, h_src_off, h_src_size, h_dst_off, i_src_off, i_src_size, i_dst_off) = (
        struct.unpack_from(">7I", patch, desc + 0x30)
    )
    base_header_size = _u32(base, 8)
    if h_src_off > base_header_size or h_src_size > base_header_size - h_src_off:
        raise XexPatchError("the patch's header source lies outside the base's header")
    if not target_headers:
        target_headers = h_dst_off + h_src_size
    header = bytearray(max(target_headers, base_header_size))
    header[:target_headers] = base[:target_headers]
    if h_src_off:
        header[h_dst_off : h_dst_off + h_src_size] = base[h_src_off : h_src_off + h_src_size]
    checks: list[str] = []
    n = _records(patch, desc + DESCRIPTOR_HEAD, desc + d_size, window_bits, header)
    checks.append(f"header: {n} records applied, {target_headers:#x} bytes")
    header = header[:target_headers]

    image, base_key = _base_image(base)
    sec = _u32(bytes(header), 0x10)
    new_key = xex._aes(xex.RETAIL_KEY, bytes(header[sec + 0x150 : sec + 0x160]), False)
    patch_sec = _u32(patch, 0x10)
    patch_key = xex._aes(new_key, patch[patch_sec + 0x150 : patch_sec + 0x160], False)
    if xex._aes(new_key, image_key_source, False) != base_key:
        raise XexPatchError("the patch was made for another base (image key mismatch)")
    checks.append("the base's image key matches the patch's")
    new_size = _u32(bytes(header), sec + 4)
    target = bytearray(image[:new_size]) + bytearray(max(0, new_size - len(image)))
    if i_src_off:
        target[i_dst_off : i_dst_off + i_src_size] = image[i_src_off : i_src_off + i_src_size]

    data = patch[_u32(patch, 8) :]
    data = data[: len(data) // 16 * 16]
    if encryption:
        data = xex._aes(patch_key, data, True)
    block_size, block_hash = _u32(patch, ffi + 12), patch[ffi + 16 : ffi + 36]
    at, blocks, records = 0, 0, 0
    while block_size:
        block = data[at : at + block_size]
        if len(block) < block_size or hashlib.sha1(block).digest() != block_hash:
            raise XexPatchError(f"patch block {blocks}: its SHA-1 does not match")
        next_size, next_hash = _u32(block, 0), block[4:24]
        records += _records(block, 24, block_size, window_bits, target)
        at += block_size
        block_size, block_hash = next_size, next_hash
        blocks += 1
    checks.append(f"image: {blocks} blocks, each SHA-1 checked, {records} records applied")
    if target[:2] != b"MZ":
        raise XexPatchError("the patched image is not a PE image")
    checks.append(f"the result is a PE image of {new_size:#x} bytes, the new header's size")
    return Patched(bytes(header), bytes(target), target_v, source_v, checks)
