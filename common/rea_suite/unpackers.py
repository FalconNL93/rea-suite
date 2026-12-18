"""The kinds `rea-suite unpack` knows, in the order detection asks them.

Each kind is a class behind one interface, `Unpacker` (detect, list, extract; unpack_base.py),
and belongs to one owner:

  a tool of the suite     unpack_tools.py: 7-Zip, msitools, cabextract, unshield, innoextract,
                          unsquashfs, Binary Refinery; run as separate programs
  REA                     unpack_rea.py: the kinds REA reads itself; no second reader here
  a reader of our own     unpack_own.py: WiX Burn, Squirrel and Velopack, ClickOnce, pbzx
  game discs              unpack_discs.py: a ZArchive and a CSO or ZSO by our own readers, an
                          Xbox disc image by extract-xiso, a CHD by chdman

The specific kinds come before the general ones: a Squirrel Setup.exe before "an executable
with a zip after it". Detection reads the file's own bytes (unpack_probe.py), never its name.
No class runs the target. Names and text that come from the target are printed by the caller
through text.printable().
"""

from __future__ import annotations

from pathlib import Path

from rea_suite import unpack_rea
from rea_suite.unpack_base import Listing, Match, Unpacker, UnpackError
from rea_suite.unpack_discs import Chd, Cso, XboxDisc, Zar
from rea_suite.unpack_own import ClickOnce, Pbzx, Squirrel, Velopack, WixBurn
from rea_suite.unpack_probe import Probe
from rea_suite.unpack_tools import (
    AppImage,
    AppImage1,
    Archive,
    AutoIt,
    Cab,
    Dmg,
    Inno,
    InstallShieldCab,
    Msi,
    Nsis,
    Nuitka,
    Rpm,
    Sfx,
    Snap,
)


class NoRoute:
    """A kind the suite recognizes and has no extractor for: said, with what would do it."""

    owner = "none"

    def __init__(self, kind: str, title: str, evidence, advice: str) -> None:
        self.kind, self.title, self._evidence, self._advice = kind, title, evidence, advice

    def detect(self, probe: Probe) -> Match | None:
        evidence = self._evidence(probe)
        return (
            Match(self.kind, self.title, self.owner, evidence, notes=[self._advice])
            if evidence
            else None
        )

    def route(self, probe: Probe, match: Match) -> str:
        return "none in the suite"

    def list(self, probe: Probe, match: Match) -> Listing:
        raise UnpackError(f"{self.title}: {self._advice}")

    def extract(self, probe: Probe, match: Match, out: Path, budget: int) -> list[str]:
        raise UnpackError(f"{self.title}: {self._advice}")


def _installshield_exe(probe: Probe) -> str | None:
    start = probe.overlay
    head = probe.read(start, 16) if start is not None else b""
    return (
        "InstallShield's stream after the image"
        if head.startswith((b"ISSetupStream", b"InstallShield"))
        else None
    )


INSTALLSHIELD_ADVICE = "no extractor in the suite (ISx reads these)"

UNPACKERS: tuple[Unpacker, ...] = (
    ClickOnce(),
    Pbzx(),
    Zar(),
    Chd(),
    Cso(),
    # Before the plain archives: a Redump image starts with an ISO 9660 video partition.
    XboxDisc(),
    Msi(),
    Cab(),
    InstallShieldCab(),
    Dmg(),
    Rpm(),
    Snap(),
    AppImage(),
    AppImage1(),
    *unpack_rea.PACKAGES,
    WixBurn(),
    Squirrel(),
    Velopack(),
    Nsis(),
    Inno(),
    AutoIt(),
    Nuitka(),
    *unpack_rea.EXECUTABLES,
    NoRoute(
        "installshield-exe", "InstallShield setup.exe", _installshield_exe, INSTALLSHIELD_ADVICE
    ),
    Sfx(),
    Archive(),
)


def detect(probe: Probe) -> tuple[Unpacker, Match] | None:
    """The first kind that knows the file, with what it found."""
    for unpacker in UNPACKERS:
        match = unpacker.detect(probe)
        if match:
            return unpacker, match
    return None
