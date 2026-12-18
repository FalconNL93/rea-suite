"""Game discs and archives as kinds of `rea-suite unpack`: a ZArchive (.zar, .wua) by the
suite's own reader, an Xbox or Xbox 360 disc image by extract-xiso, and the packed images that
`rea-suite disc` turns back into plain ones (CHD by chdman, CSO and ZSO by the suite's reader).

The readers are zar.py, xdvdfs.py (it finds the game partition; extract-xiso reads the files),
chd.py and ciso.py; the classes here give them the interface of every other kind.
"""

from __future__ import annotations

import fnmatch
import re
import struct
from pathlib import Path

from rea_suite import chd, ciso, containers, disc, xdvdfs, zar
from rea_suite.unpack_base import (
    MAX_NAMES,
    Entry,
    Listing,
    Match,
    OverBudget,
    UnpackError,
    run_into,
    shown,
    tool,
)
from rea_suite.unpack_own import OwnKind
from rea_suite.unpack_probe import Probe
from rea_suite.unpack_tools import ToolKind

XEX_NOTE = (
    "an Xbox 360 game: default.xex is its program"
    " (unpack extract --glob default.xex, then rea-suite xbox360 info <default.xex>)"
)


def xex_note(paths: list[str]) -> list[str]:
    return [XEX_NOTE] if any(path.lower() == "default.xex" for path in paths) else []


def matching(entries: list[containers.Entry], globs: list[str]) -> list[containers.Entry]:
    """The files whose path matches one of the patterns, without case (`*` crosses folders)."""
    patterns = [pattern.strip("/").lower() for pattern in globs]
    return [
        entry
        for entry in entries
        if not entry.is_dir and any(fnmatch.fnmatchcase(entry.path.lower(), p) for p in patterns)
    ]


class Zar(OwnKind):
    kind, title, reader = "zar", "ZArchive (.zar, .wua)", "zar.py"

    def detect(self, probe: Probe) -> Match | None:
        if probe.tail[-8:] != struct.pack(">II", zar.VERSION1, zar.MAGIC):
            return None
        return Match(self.kind, self.title, self.owner, "ZArchive's version and magic at the end")

    def _open(self, probe: Probe) -> zar.ZarArchive:
        try:
            return zar.ZarArchive(probe.path)
        except ValueError as exc:
            raise UnpackError(str(exc)) from None

    def list(self, probe: Probe, match: Match) -> Listing:
        archive = self._open(probe)
        try:
            files = [e for e in archive.tree().entries if not e.is_dir][:MAX_NAMES]
        finally:
            archive.close()
        notes = xex_note([e.path for e in files])
        return Listing([Entry(e.path, e.size) for e in files], text="\n".join(notes))

    def extract(self, probe: Probe, match: Match, out: Path, budget: int) -> list[str]:
        return self.extract_some(probe, match, out, budget, [])

    def extract_some(
        self, probe: Probe, match: Match, out: Path, budget: int, globs: list[str]
    ) -> list[str]:
        """The files that match a pattern, or everything when no pattern is given."""
        archive = self._open(probe)
        try:
            tree = archive.tree()
            chosen = matching(tree.entries, globs) if globs else tree.entries
            if globs and not chosen:
                raise UnpackError(f"nothing in the archive matches {' '.join(globs)}")
            if sum(entry.size for entry in chosen) > budget:
                raise OverBudget()
            try:
                containers.extract(archive, chosen, out)
            except ValueError as exc:
                raise UnpackError(str(exc)) from None
            notes = xex_note([e.path for e in tree.entries])
            return notes + [f"skipped: {note}" for note in tree.skipped]
        finally:
            archive.close()


class XboxDisc(ToolKind):
    """An Xbox or Xbox 360 disc image: an XISO, or a Redump image whose game partition lies
    after a DVD video partition, which is all 7-Zip sees of it."""

    kind, title, owner = "xdvdfs", "Xbox or Xbox 360 disc image (XDVDFS)", "extract-xiso"
    PACKAGE = "tools.yml extract-xiso"

    def detect(self, probe: Probe) -> Match | None:
        try:
            found = xdvdfs.find_partition(probe.path)
        except OSError:
            return None
        if found is None:
            return None
        layout, offset = found
        evidence = (
            f"MICROSOFT*XBOX*MEDIA in sector 32 of the game partition ({layout}, at {offset:#x})"
        )
        return Match(self.kind, self.title, self.owner, evidence, {"layout": layout})

    def list_command(self, probe: Probe, match: Match) -> list[str]:
        return [tool("extract-xiso", self.PACKAGE), "-l", str(probe.path)]

    def extract_command(self, probe: Probe, match: Match, out: Path) -> list[str]:
        return [tool("extract-xiso", self.PACKAGE), "-x", "-d", str(out), str(probe.path)]

    def parse(self, output: str) -> list[Entry]:
        """Rows are `/path (N bytes)`; a folder's path ends with a slash."""
        rows = (re.fullmatch(r"/(.*[^/]) \((\d+) bytes\)", line) for line in output.splitlines())
        return [Entry(row[1], int(row[2])) for row in rows if row][:MAX_NAMES]

    def list(self, probe: Probe, match: Match) -> Listing:
        found = super().list(probe, match)
        found.text = "\n".join(xex_note([entry.path for entry in found.entries]))
        return found


class Chd(OwnKind):
    """chdman writes the plain image; what is in that image is the next level's."""

    kind, title, owner = "chd", "CHD disc image", "chdman"

    def detect(self, probe: Probe) -> Match | None:
        if not chd.is_chd(probe.head):
            return None
        match = Match(self.kind, self.title, self.owner, "MComprHD at the start")
        try:
            facts = chd.read(probe.path)
        except (chd.ChdError, OSError) as exc:
            match.notes.append(str(exc))
            return match
        match.title = f"CHD disc image ({facts['kind']})"
        match.details = {key: facts[key] for key in ("kind", "logical_bytes", "chdman", "extension")}  # fmt: skip
        match.notes.append("unpacks to the plain image: --deep opens an ISO (7-Zip)")
        return match

    def _facts(self, probe: Probe) -> dict:
        try:
            return chd.read(probe.path)
        except chd.ChdError as exc:
            raise UnpackError(str(exc)) from None

    def _command(self, probe: Probe, out: Path) -> list[str]:
        facts = self._facts(probe)
        target = out / (probe.path.stem + facts["extension"])
        return chd.command(tool("chdman", "mame-tools"), probe.path, facts, target)

    def route(self, probe: Probe, match: Match) -> str:
        return shown(self._command(probe, Path("<dir>")))

    def list(self, probe: Probe, match: Match) -> Listing:
        facts = self._facts(probe)
        return Listing([Entry(probe.path.stem + facts["extension"], facts["logical_bytes"])])

    def extract(self, probe: Probe, match: Match, out: Path, budget: int) -> list[str]:
        if self._facts(probe)["logical_bytes"] > budget:
            raise OverBudget()
        run_into(self._command(probe, out), out, budget)
        return []


class Cso(OwnKind):
    kind, title, reader = "cso", "CSO or ZSO disc image", "ciso.py"
    _format = disc.Ciso()

    def detect(self, probe: Probe) -> Match | None:
        if not ciso.is_ciso(probe.head):
            return None
        return Match(
            self.kind,
            self.title,
            self.owner,
            f"{probe.head[:4].decode()} at the start",
            notes=["unpacks to an ISO: --deep opens it (7-Zip)"],
        )

    def list(self, probe: Probe, match: Match) -> Listing:
        try:
            facts = self._format.info(probe.path)
        except ciso.CisoError as exc:
            raise UnpackError(str(exc)) from None
        return Listing([Entry(self._format.output(probe.path), facts["iso_bytes"])])

    def extract(self, probe: Probe, match: Match, out: Path, budget: int) -> list[str]:
        out.mkdir(parents=True, exist_ok=True)
        target = out / self._format.output(probe.path)
        try:
            self._format.convert(probe.path, target, force=False, limit=budget)
        except disc.TooLarge:
            raise OverBudget() from None
        except ciso.CisoError as exc:
            raise UnpackError(str(exc)) from None
        return []
