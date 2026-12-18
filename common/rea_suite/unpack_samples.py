"""Small files made in memory for the tests of `rea-suite unpack`: a PE image with sections,
resources and appended data, an ELF image, an OLE compound file header, a stored cabinet, a pbzx
stream. Each is the least that the format's own readers accept, built from the public layouts;
none is taken from a real program."""

from __future__ import annotations

import io
import lzma
import struct
import zipfile

SECTION_ALIGN = 0x1000
FILE_ALIGN = 0x200


def _pad(data: bytes, to: int) -> bytes:
    return data + bytes(-len(data) % to)


def resource_section(resources: list[tuple[int | str, int | str, bytes]], rva: int) -> bytes:
    """A .rsrc section: three directory levels (type, name, one language), names as strings or
    numbers, then the data entries, the name strings and the data."""
    types: dict[int | str, dict[int | str, bytes]] = {}
    for type_, name, data in resources:
        types.setdefault(type_, {})[name] = data

    def ordered(keys) -> list:  # named entries come before numbered ones
        return sorted(keys, key=lambda k: (isinstance(k, int), k))

    leaves = [(t, n) for t in ordered(types) for n in ordered(types[t])]
    type_at = 16 + 8 * len(types)
    name_at, at = {}, type_at
    for t in ordered(types):
        name_at[t] = at
        at += 16 + 8 * len(types[t])
    language_at = {leaf: at + 24 * i for i, leaf in enumerate(leaves)}
    entry_at = {leaf: at + 24 * len(leaves) + 16 * i for i, leaf in enumerate(leaves)}
    at += 40 * len(leaves)
    strings, string_at = b"", {}
    for key in [t for t in types if isinstance(t, str)] + [n for _, n in leaves if isinstance(n, str)]:  # fmt: skip
        if key not in string_at:
            string_at[key] = at + len(strings)
            strings += struct.pack("<H", len(key)) + key.encode("utf-16-le")
    data_at, blobs = {}, b""
    for leaf in leaves:
        data_at[leaf] = at + len(strings) + len(blobs)
        blobs += _pad(types[leaf[0]][leaf[1]], 4)

    def directory(keys: list, target) -> bytes:
        named = sum(isinstance(k, str) for k in keys)
        out = struct.pack("<IIHHHH", 0, 0, 0, 0, named, len(keys) - named)
        for key in keys:
            name = 0x80000000 | string_at[key] if isinstance(key, str) else key
            out += struct.pack("<II", name, target(key))
        return out

    out = directory(ordered(types), lambda t: 0x80000000 | name_at[t])
    for t in ordered(types):
        out += directory(ordered(types[t]), lambda n, t=t: 0x80000000 | language_at[(t, n)])
    for leaf in leaves:
        out += directory([1033], lambda _, leaf=leaf: entry_at[leaf])
    for leaf in leaves:
        out += struct.pack("<IIII", rva + data_at[leaf], len(types[leaf[0]][leaf[1]]), 0, 0)
    return out + strings + blobs


def pe(
    sections: list[tuple[str, bytes]] = (),
    resources: list[tuple[int | str, int | str, bytes]] = (),
    overlay: bytes = b"",
) -> bytes:
    """A PE32 image with the sections given (a .text is always first), a .rsrc when resources
    are given, and `overlay` after the last section."""
    parts = [(".text", b"\xc3"), *sections]
    if resources:
        rva = SECTION_ALIGN * (len(parts) + 1)
        parts.append((".rsrc", resource_section(list(resources), rva)))
    headers = FILE_ALIGN * 2
    table, body, at = b"", b"", headers
    for index, (name, data) in enumerate(parts):
        raw = _pad(data, FILE_ALIGN)
        table += struct.pack("<8sIIIIIIHHI", name.encode(), len(data), SECTION_ALIGN * (index + 1), len(raw), at, 0, 0, 0, 0, 0x40000040)  # fmt: skip
        body += raw
        at += len(raw)
    directories = [(0, 0)] * 16
    if resources:
        directories[2] = (SECTION_ALIGN * len(parts), len(parts[-1][1]))
    optional = struct.pack("<HBB", 0x10B, 14, 0) + bytes(88) + struct.pack("<I", 16)
    optional += b"".join(struct.pack("<II", *d) for d in directories)
    coff = struct.pack("<HHIIIHH", 0x14C, len(parts), 0, 0, 0, len(optional), 0x102)
    dos = b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40)
    return _pad(dos + b"PE\0\0" + coff + optional + table, headers) + body + overlay


def elf(marker: bytes = b"", after: bytes = b"") -> bytes:
    """A 64-bit little-endian ELF image: a header, 16 bytes of one section and the section
    header table. `marker` goes at offset 8 (an AppImage's AI 02), `after` behind the image."""
    section = b"\x90" * 16
    table_at = 64 + len(section)
    header = b"\x7fELF\x02\x01\x01\x00" + marker.ljust(8, b"\0")
    header += struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0, 0, table_at, 0, 64, 0, 0, 64, 2, 0)
    null = bytes(64)
    text = struct.pack("<IIQQQQIIQQ", 0, 1, 0, 0, 64, len(section), 0, 0, 1, 0)
    return header + section + null + text + after


def ole(clsid: bytes) -> bytes:
    """An OLE compound file's header and its first directory sector, the root entry with
    `clsid`: what tells an MSI database from another compound file."""
    header = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(16)
    header += struct.pack("<HHHH", 0x3E, 3, 0xFFFE, 9) + bytes(0x30 - 0x20)
    header += struct.pack("<I", 0)  # the directory starts in sector 0
    root = "Root Entry".encode("utf-16-le").ljust(64, b"\0") + struct.pack("<HBB", 22, 5, 1)
    root += struct.pack("<III", 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF) + clsid
    return _pad(header, 512) + _pad(root, 512)


def cab(name: str, data: bytes) -> bytes:
    """A cabinet with one stored (not compressed) file, as cabextract reads it."""
    file_entry = struct.pack("<IIHHHH", len(data), 0, 0, 0x5A21, 0, 0x20) + name.encode() + b"\0"
    block = struct.pack("<IHH", 0, len(data), len(data)) + data
    files_at = 36 + 8
    data_at = files_at + len(file_entry)
    folder = struct.pack("<IHH", data_at, 1, 0)
    size = data_at + len(block)
    header = b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, size, 0, files_at, 0, 3, 1, 1, 1, 0, 0, 0)
    return header + folder + file_entry + block


def pbzx_stream(chunks: list[tuple[bytes, bool]]) -> bytes:
    """A pbzx stream of the chunks given: (plain bytes, packed with XZ or stored)."""
    more = 0x01000000
    out = b"pbzx" + struct.pack(">Q", more)
    for index, (plain, packed) in enumerate(chunks):
        body = lzma.compress(plain, format=lzma.FORMAT_XZ) if packed else plain
        flags = more if index < len(chunks) - 1 else 0
        out += struct.pack(">QQ", flags, len(body)) + body
    return out


def zip_of(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as packed:
        for name, data in files.items():
            packed.writestr(name, data)
    return buffer.getvalue()


def burn_section(stub: int, sizes: list[int], signature: tuple[int, int] = (0, 0), version: int = 2) -> bytes:  # fmt: skip
    """The .wixburn section of a bundle whose stub is `stub` bytes, with containers of `sizes`."""
    header = struct.pack("<II16sIIIIII", 0x00F14300, version, bytes(range(16)), stub, 0, *signature, 1, len(sizes))  # fmt: skip
    return header + struct.pack(f"<{len(sizes)}I", *sizes)
