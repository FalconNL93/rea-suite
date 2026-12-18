"""The kinds REA reads itself: MSIX and AppX, asar, PyInstaller, .NET single-file, Node, Bun
and Deno executables, macOS installer packages. This file only tells them from their bytes and
hands them over: `list` is `rea inspect-artifact`, `extract` is `rea extract-artifact`. There
is no second reader of these formats here. A .deb is the one mixed kind: REA inspects it and
has no extraction for it, so 7-Zip extracts it.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from rea_suite.unpack_base import ROOT, Listing, Match, capture, run_into, shown, zip_has
from rea_suite.unpack_probe import RT_RCDATA, Probe
from rea_suite.unpack_tools import SevenZip

REA = ["node", str(ROOT / "node_modules/rea-agents/scripts/rea.mjs")]


def _is_program(probe: Probe) -> bool:
    return bool(
        probe.pe or probe.elf_end or probe.head[:4] in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
    )


def _xar(probe: Probe) -> str | None:
    return "xar! at the start" if probe.head[:4] == b"xar!" else None


def _msix(probe: Probe) -> str | None:
    names = ("AppxManifest.xml", "AppxMetadata/AppxBundleManifest.xml")
    if probe.head[:4] == b"PK\x03\x04" and zip_has(probe, lambda n: n in names):
        return "a zip with an Appx manifest"
    return None


def _asar(probe: Probe) -> str | None:
    """Electron's archive: a pickle of 4 and the header's size, then the header as JSON."""
    return (
        "asar's header"
        if probe.head[:4] == b"\x04\0\0\0" and probe.head[16:24] == b'{"files"'
        else None
    )


def _pyinstaller(probe: Probe) -> str | None:
    """PyInstaller's archive ends with a cookie; a signed PE has its signature after it."""
    cookie = b"MEI\x0c\x0b\x0a\x0b\x0e"
    if not _is_program(probe):
        return None
    signature = probe.pe.signature[0] if probe.pe else 0
    before = probe.read(max(0, signature - 8192), 8192) if signature else b""
    return (
        "PyInstaller's cookie (MEI) at the end"
        if cookie in probe.tail or cookie in before
        else None
    )


def _dotnet_bundle(probe: Probe) -> str | None:
    """A .NET single-file host: the SHA-256 of ".net core bundle", and before it the offset of
    the bundle's header (zero in a host that carries no bundle)."""
    if not _is_program(probe):
        return None
    at = probe.find(hashlib.sha256(b".net core bundle").digest(), 0, probe.overlay)
    if at >= 8 and probe.read(at - 8, 8) != bytes(8):
        return f".NET's bundle marker at {at:#x} with a header offset"
    return None


def _node_sea(probe: Probe) -> str | None:
    if probe.pe and probe.pe.resource(RT_RCDATA, "NODE_SEA_BLOB"):
        return "the resource NODE_SEA_BLOB"
    if _is_program(probe) and probe.find(b"NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1") >= 0:
        return "Node's single-executable fuse, set"
    return None


def _bun(probe: Probe) -> str | None:
    if probe.pe and probe.pe.section(".bun"):
        return "the section .bun"
    return (
        "Bun's trailer at the end"
        if _is_program(probe) and b"\n---- Bun! ----\n" in probe.tail
        else None
    )


def _deno(probe: Probe) -> str | None:
    return (
        "Deno's trailer (d3n0l4nd) at the end"
        if _is_program(probe) and b"d3n0l4nd" in probe.tail
        else None
    )


def rea_inspection(probe: Probe) -> Listing:
    command = [*REA, "inspect-artifact", str(probe.path)]
    return Listing(text=capture(command), command=["rea", *command[2:]])


class Deb(SevenZip):
    """REA inspects a .deb (control fields, maintainer scripts, files) and does not extract
    one, so `list` is REA's inspection and `extract` is 7-Zip's."""

    kind, title, owner = "deb", "Debian package", "REA, 7-Zip"
    note = (
        "7-Zip gives data.tar: --deep opens it; the control data is REA's (rea inspect-deb-package)"
    )

    def evidence(self, probe: Probe) -> str | None:
        if probe.head[:21] == b"!<arch>\ndebian-binary":
            return "an ar archive that starts with debian-binary"
        return None

    def list(self, probe: Probe, match: Match) -> Listing:
        return rea_inspection(probe)


class ReaKind:
    """A kind REA reads itself: `list` is REA's inspection, `extract` REA's extraction."""

    owner = "REA"

    def __init__(self, kind: str, title: str, evidence, note: str = "") -> None:
        self.kind, self.title, self._evidence, self._note = kind, title, evidence, note

    def detect(self, probe: Probe) -> Match | None:
        evidence = self._evidence(probe)
        if not evidence:
            return None
        return Match(
            self.kind, self.title, self.owner, evidence, notes=[self._note] if self._note else []
        )

    def route(self, probe: Probe, match: Match) -> str:
        return shown(["rea", "extract-artifact", str(probe.path), "--output-root", "<dir>"])

    def list(self, probe: Probe, match: Match) -> Listing:
        return rea_inspection(probe)

    def extract(self, probe: Probe, match: Match, out: Path, budget: int) -> list[str]:
        # REA makes the folder itself and refuses one that is there.
        if out.exists():
            out.rmdir()
        out.parent.mkdir(parents=True, exist_ok=True)
        limits = json.dumps({"expanded_bytes": budget})
        command = [
            *REA,
            "extract-artifact",
            str(probe.path),
            "--output-root",
            str(out),
            "--artifact-limits",
            limits,
            "--detail",
            "summary",
            "--evidence_output",
            str(out) + ".evidence.json",
        ]
        run_into(command, out, budget, make=False)
        return [f"REA's Evidence: {out.name}.evidence.json"]


PKG_NOTE = "REA does not decode a pbzx Payload: --deep does (pbzx.py), then 7-Zip opens the cpio"
PYINSTALLER_NOTE = "pyinstxtractor-ng (a uv tool of the suite) unpacks it too"

# Packages, told by their first bytes; and executables that carry an application.
PACKAGES = (
    ReaKind("macos-pkg", "macOS installer package (xar)", _xar, PKG_NOTE),
    Deb(),
    ReaKind("asar", "Electron asar archive", _asar),
    ReaKind("msix", "MSIX or AppX package", _msix),
)
EXECUTABLES = (
    ReaKind("pyinstaller", "PyInstaller executable", _pyinstaller, PYINSTALLER_NOTE),
    ReaKind("dotnet-bundle", ".NET single-file executable", _dotnet_bundle),
    ReaKind("node-sea", "Node.js single executable application", _node_sea),
    ReaKind("bun", "Bun standalone executable", _bun),
    ReaKind("deno", "Deno standalone executable", _deno),
)
