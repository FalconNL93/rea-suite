"""A WiX Burn bundle (a setup.exe made with WiX's bootstrapper): where its containers are.

The bundle is the Burn engine (a PE image) with containers appended, and a `.wixburn` section
that says where they are. The section, little-endian (WiX, src/burn/engine/section.cpp and
inc/engine.h; the layout as facts, no code taken):

  u32 magic 0x00f14300, u32 version (2), 16 bytes bundle id,
  u32 stub size, u32 original checksum, u32 original signature offset, u32 its size,
  u32 container format (1: cabinet), u32 container count, u32 size of each container

Container 0 holds the bootstrapper's own interface and the manifest; it starts where the stub
ends. The other containers hold the packages (MSI, EXE, MSU); they start where the engine ends:
after the engine's signature when the header or the PE names one, else after container 0.
"""

from __future__ import annotations

import struct
import uuid

from rea_suite.unpack_probe import Part, Probe

SECTION = ".wixburn"
MAGIC = 0x00F14300
VERSION = 2
HEADER = struct.Struct("<II16sIIIIII")
MAX_CONTAINERS = 64


class BurnError(Exception):
    """A .wixburn section that does not hold what the format says."""


def is_bundle(probe: Probe) -> bool:
    return bool(probe.pe and probe.pe.section(SECTION))


def read(probe: Probe) -> dict:
    """The bundle id, the version and the containers that are in the file, as Parts."""
    section = probe.pe.section(SECTION) if probe.pe else None
    if section is None:
        raise BurnError("no .wixburn section")
    data = probe.read(section.offset, min(section.size, HEADER.size + 4 * MAX_CONTAINERS))
    if len(data) < HEADER.size:
        raise BurnError("the .wixburn section is shorter than its header")
    magic, version, bundle, stub, _, sign_at, sign_size, form, count = HEADER.unpack_from(data)
    if magic != MAGIC:
        raise BurnError(f"the .wixburn section starts with {magic:#010x}, not {MAGIC:#010x}")
    count = min(count, (len(data) - HEADER.size) // 4)
    sizes = struct.unpack_from(f"<{count}I", data, HEADER.size)
    if sign_at:
        engine = sign_at + sign_size
    elif probe.pe.signature[0]:
        engine = sum(probe.pe.signature)
    else:
        engine = stub + (sizes[0] if sizes else 0)
    parts, at = [], engine
    for index, size in enumerate(sizes):
        offset = stub if index == 0 else at
        if index:
            at += size
        if size and offset + size <= probe.size:
            cabinet = probe.read(offset, 4) == b"MSCF"
            stem = "ux" if index == 0 else f"attached-{index}"
            parts.append(Part(f"{stem}.cab" if cabinet else f"{stem}.bin", offset, size))
    return {
        "bundle_id": str(uuid.UUID(bytes_le=bundle)),
        "version": version,
        "format": form,
        "containers": count,
        "parts": parts,
    }
