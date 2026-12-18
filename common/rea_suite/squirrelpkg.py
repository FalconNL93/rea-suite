"""The package inside a Squirrel or Velopack Setup.exe, found without running it.

Squirrel.Windows (MIT; src/Setup/UpdateRunner.cpp and resource.h): Setup.exe holds a zip in its
resource of type "DATA" with id 131 (IDR_UPDATE_ZIP). The zip holds Update.exe, RELEASES and
the application's <id>-<version>-full.nupkg.

Velopack (MIT; src/vpk/Velopack.Packaging.Windows/SetupBundle.cs), also Clowd.Squirrel before it:
the .nupkg is appended to Setup.exe. The stub holds a 48-byte record: the package's offset and
length (two little-endian 64-bit numbers), then the SHA-256 of the text "squirrel bundle". The
packer finds the record by that hash and fills in the two numbers.

A .nupkg is a zip: the application's files are under lib/.
"""

from __future__ import annotations

import hashlib
import struct

from rea_suite.unpack_probe import Part, Probe

SQUIRREL_RESOURCE = ("DATA", 131)
VELOPACK_MARK = hashlib.sha256(b"squirrel bundle").digest()
ZIP = b"PK\x03\x04"


def squirrel(probe: Probe) -> Part | None:
    """The zip in Squirrel's DATA resource, None if this is not a Squirrel Setup.exe."""
    found = probe.pe.resource(*SQUIRREL_RESOURCE) if probe.pe else None
    if found is None or probe.read(found.offset, 4) != ZIP:
        return None
    return Part("update.zip", found.offset, found.size)


def velopack(probe: Probe) -> Part | None:
    """The appended .nupkg, None without a filled-in bundle record."""
    if probe.pe is None:
        return None
    at = probe.find(VELOPACK_MARK, 0, probe.pe.overlay or probe.size)
    if at < 16:
        return None
    offset, length = struct.unpack("<qq", probe.read(at - 16, 16))
    if offset <= 0 or length <= 0 or offset + length > probe.size:
        return None
    if probe.read(offset, 4) != ZIP:
        return None
    return Part("package.nupkg", offset, length)
