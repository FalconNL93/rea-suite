"""The kinds a tool of the suite owns: 7-Zip, msitools, cabextract, unshield, unsquashfs,
innoextract and Binary Refinery. A class says how the kind is told from the file's bytes, which
commands list and extract it, and how the tool's listing reads. The tools run as separate
programs (unpack_base.py); Binary Refinery through refinery_run.py, in its own environment.
"""

from __future__ import annotations

import json
import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path

from rea_suite import bounded, refinery_run
from rea_suite.unpack_base import (
    EXTRACT_TIMEOUT,
    MAX_NAMES,
    ROOT,
    Entry,
    Listing,
    Match,
    OverBudget,
    UnpackError,
    capture,
    last_line,
    run_into,
    seven_zip,
    shown,
    tool,
    zip_has,
)
from rea_suite.unpack_probe import RT_RCDATA, Probe

HELPER = Path(refinery_run.__file__)


class ToolKind:
    """A kind one program lists and extracts. A subclass names the program and its commands."""

    kind = ""
    title = ""
    owner = ""
    note = ""  # said with every match of the kind
    ok: tuple[int, ...] = (0,)

    def detect(self, probe: Probe) -> Match | None:
        evidence = self.evidence(probe)
        if not evidence:
            return None
        notes = [self.note] if self.note else []
        return Match(self.kind, self.title, self.owner, evidence, notes=notes)

    def evidence(self, probe: Probe) -> str | None:
        raise NotImplementedError

    def list_command(self, probe: Probe, match: Match) -> list[str]:
        raise NotImplementedError

    def extract_command(self, probe: Probe, match: Match, out: Path) -> list[str]:
        raise NotImplementedError

    def parse(self, output: str) -> list[Entry]:
        """Entries from the program's listing; one path per line unless a subclass knows more."""
        return [Entry(line) for line in output.splitlines() if line.strip()][:MAX_NAMES]

    def route(self, probe: Probe, match: Match) -> str:
        return shown(self.extract_command(probe, match, Path("<dir>")))

    def list(self, probe: Probe, match: Match) -> Listing:
        command = self.list_command(probe, match)
        return Listing(self.parse(capture(command, self.ok)), command=command)

    def extract(self, probe: Probe, match: Match, out: Path, budget: int) -> list[str]:
        command = self.extract_command(probe, match, out)
        code = run_into(command, out, budget, self.ok)
        return [f"{Path(command[0]).name} ended with warnings (exit {code})"] if code else []


class SevenZip(ToolKind):
    """Anything 7-Zip opens. `archive_type` names the format where 7-Zip would pick another."""

    owner = "7-Zip"
    ok = (0, 1)  # 1: warnings (a file it could not set a date on, a link it refused)
    archive_type = ""

    def _type(self, match: Match) -> list[str]:
        name = match.details.get("type", self.archive_type)
        return [f"-t{name}"] if name else []

    def list_command(self, probe: Probe, match: Match) -> list[str]:
        options = ["-slt", "-ba", "-sccUTF-8", *self._type(match)]
        return [seven_zip(), "l", *options, "--", str(probe.path)]

    def extract_command(self, probe: Probe, match: Match, out: Path) -> list[str]:
        options = ["-y", "-bso0", "-bsp0", *self._type(match), f"-o{out}"]
        return [seven_zip(), "x", *options, "--", str(probe.path)]

    def parse(self, output: str) -> list[Entry]:
        entries = []
        for block in output.replace("\r\n", "\n").split("\n\n"):
            row = dict(line.split(" = ", 1) for line in block.splitlines() if " = " in line)
            if (
                "Path" not in row
                or row.get("Folder") == "+"
                or row.get("Attributes", "").startswith("D")
            ):
                continue
            size = row.get("Size", "")
            entries.append(Entry(row["Path"], int(size) if size.isdigit() else None))
        return entries[:MAX_NAMES]


class Nsis(SevenZip):
    kind, title, archive_type = "nsis", "NSIS installer", "Nsis"
    MARK = b"\xef\xbe\xad\xdeNullsoftInst"  # NSIS's first header, after 4 bytes of flags

    def evidence(self, probe: Probe) -> str | None:
        start = probe.overlay
        if start is None or probe.find(self.MARK, start, start + 64 * 1024) < 0:
            return None
        return f"NSIS's first header in the data after the image (at {start:#x})"

    def extract(self, probe: Probe, match: Match, out: Path, budget: int) -> list[str]:
        notes = super().extract(probe, match, out, budget)
        # 7-Zip gives the files; the installer's script is Binary Refinery's (xtnsis).
        try:
            refinery("xtnsis", probe, out / "[NSIS]", budget, ["setup.nsis"])
            notes.append("the installer's script: [NSIS]/setup.nsis (Binary Refinery's xtnsis)")
        except UnpackError as exc:
            notes.append(f"no installer script: {exc}")
        return notes


class Dmg(SevenZip):
    kind, title = "dmg", "Apple disk image (DMG)"

    def evidence(self, probe: Probe) -> str | None:
        return (
            "the koly trailer in the last 512 bytes" if probe.tail[-512:-508] == b"koly" else None
        )


class Rpm(SevenZip):
    kind, title = "rpm", "RPM package"
    note = "7-Zip gives the payload (a compressed cpio): --deep opens it; rpm2cpio does the same"

    def evidence(self, probe: Probe) -> str | None:
        return "RPM's lead magic" if probe.head[:4] == b"\xed\xab\xee\xdb" else None


class Sfx(SevenZip):
    """An executable with an archive after its image: a 7-Zip, zip or RAR self-extractor."""

    kind, title = "sfx", "self-extracting archive"
    MAGIC = ((b"7z\xbc\xaf\x27\x1c", "7z"), (b"PK\x03\x04", "zip"), (b"Rar!\x1a\x07", "Rar"))

    def detect(self, probe: Probe) -> Match | None:
        start = probe.overlay
        if start is None:
            return None
        head = probe.read(start, 64 * 1024)
        for magic, name in self.MAGIC:
            at = head.find(magic)
            if at >= 0:
                return Match(
                    self.kind,
                    f"{self.title} ({name})",
                    self.owner,
                    f"a {name} archive after the image (at {start + at:#x})",
                    {"type": name},
                )
        return None


class Archive(SevenZip):
    """The plain archives and images 7-Zip opens: what a level of unpacking leaves behind."""

    kind, title = "archive", "archive"
    MAGIC = (
        (0, b"PK\x03\x04", "zip archive"),
        (0, b"7z\xbc\xaf\x27\x1c", "7z archive"),
        (0, b"Rar!\x1a\x07", "RAR archive"),
        (0, b"\x1f\x8b", "gzip file"),
        (0, b"\xfd7zXZ\x00", "XZ file"),
        (0, b"BZh", "bzip2 file"),
        (0, b"\x28\xb5\x2f\xfd", "Zstandard file"),
        (0, b"070701", "cpio archive"),
        (0, b"070702", "cpio archive"),
        (0, b"070707", "cpio archive"),
        (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE compound file"),
        (257, b"ustar", "tar archive"),
        (0x8001, b"CD001", "ISO 9660 image"),
        (0x8001, b"BEA01", "UDF image"),
    )

    def detect(self, probe: Probe) -> Match | None:
        for offset, magic, title in self.MAGIC:
            if probe.head[offset : offset + len(magic)] != magic:
                continue
            match = Match(self.kind, title, self.owner, f"its magic at {offset:#x}")
            if magic[:2] == b"PK" and zip_has(
                probe, lambda n: n.endswith(".nuspec") and "/" not in n
            ):
                match.title = "NuGet package (a zip)"
                match.notes.append(
                    "the application's files are under lib/; rea inspect-nuget-nupkg reads its identity"
                )
            return match
        return None


class AppImage1(SevenZip):
    kind, title = "appimage1", "AppImage (type 1: an ISO 9660 image)"

    def evidence(self, probe: Probe) -> str | None:
        return (
            "ELF with AI 01 at offset 8"
            if probe.elf_end and probe.head[8:11] == b"AI\x01"
            else None
        )


class Msi(ToolKind):
    kind, title, owner = "msi", "Windows Installer package (MSI)", "msitools"
    # The class id of an MSI database in the root entry of the OLE compound file.
    CLSID = bytes.fromhex("84100c0000000000c000000000000046")

    def evidence(self, probe: Probe) -> str | None:
        head = probe.head
        if head[:8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" or len(head) < 0x34:
            return None
        shift = struct.unpack_from("<H", head, 0x1E)[0]
        sector = struct.unpack_from("<I", head, 0x30)[0]
        if not 9 <= shift <= 12 or sector > 0x00FFFFFF:
            return None
        root = probe.read(((sector + 1) << shift) + 0x50, 16)
        return (
            "an OLE compound file whose root has the MSI class id" if root == self.CLSID else None
        )

    def list_command(self, probe: Probe, match: Match) -> list[str]:
        return [tool("msiextract", "msitools"), "-l", str(probe.path)]

    def extract_command(self, probe: Probe, match: Match, out: Path) -> list[str]:
        return [tool("msiextract", "msitools"), "-C", str(out), str(probe.path)]


class Cab(ToolKind):
    kind, title, owner = "cab", "Microsoft cabinet (CAB)", "cabextract"

    def evidence(self, probe: Probe) -> str | None:
        return "MSCF at the start" if probe.head[:4] == b"MSCF" else None

    def list_command(self, probe: Probe, match: Match) -> list[str]:
        return [tool("cabextract", "cabextract"), "-l", str(probe.path)]

    def extract_command(self, probe: Probe, match: Match, out: Path) -> list[str]:
        return [tool("cabextract", "cabextract"), "-q", "-d", str(out), str(probe.path)]

    def parse(self, output: str) -> list[Entry]:
        """Rows are `size | date time | name`."""
        entries = []
        for line in output.splitlines():
            cells = line.split(" | ", 2)
            if len(cells) == 3 and cells[0].strip().isdigit():
                entries.append(Entry(cells[2], int(cells[0])))
        return entries[:MAX_NAMES]


class InstallShieldCab(ToolKind):
    kind, title, owner = "installshield-cab", "InstallShield cabinet", "unshield"
    note = "give unshield data1.cab; its data1.hdr and data2.cab have to be beside it"

    def evidence(self, probe: Probe) -> str | None:
        return "ISc( at the start" if probe.head[:4] == b"ISc(" else None

    def list_command(self, probe: Probe, match: Match) -> list[str]:
        return [tool("unshield", "unshield"), "l", str(probe.path)]

    def extract_command(self, probe: Probe, match: Match, out: Path) -> list[str]:
        return [tool("unshield", "unshield"), "-d", str(out), "x", str(probe.path)]

    def parse(self, output: str) -> list[Entry]:
        """Rows are `size  path`; the totals below them have no path."""
        rows = (re.fullmatch(r"\s*(\d+)\s\s(\S.*)", line) for line in output.splitlines())
        return [Entry(row[2], int(row[1])) for row in rows if row][:MAX_NAMES]


class SquashFs(ToolKind):
    """A squashfs image at an offset: a Snap is one, an AppImage (type 2) has one after its
    runtime. unsquashfs reads it; the AppImage itself is never run."""

    owner = "unsquashfs"
    ok = (0, 2)  # 2: files it could not make without root (device nodes)

    def offset(self, probe: Probe) -> int | None:
        raise NotImplementedError

    def detect(self, probe: Probe) -> Match | None:
        offset = self.offset(probe)
        if offset is None:
            return None
        if probe.read(offset, 4) != b"hsqs":
            if not offset:
                return None
            return Match(
                self.kind,
                self.title,
                self.owner,
                f"no squashfs image at {offset:#x}",
                {"offset": None},
                ["the image after the runtime is not squashfs (DwarFS?): no route in the suite"],
            )
        return Match(
            self.kind,
            self.title,
            self.owner,
            f"a squashfs image at {offset:#x}",
            {"offset": offset},
        )

    def _offset(self, match: Match) -> list[str]:
        if match.details["offset"] is None:
            raise UnpackError(match.notes[0])
        return ["-o", str(match.details["offset"])] if match.details["offset"] else []

    def list_command(self, probe: Probe, match: Match) -> list[str]:
        return [
            tool("unsquashfs", "squashfs-tools"),
            "-l",
            "-d",
            "",
            *self._offset(match),
            str(probe.path),
        ]

    def extract_command(self, probe: Probe, match: Match, out: Path) -> list[str]:
        return [
            tool("unsquashfs", "squashfs-tools"),
            "-n",
            "-f",
            "-no-xattrs",
            "-d",
            str(out),
            *self._offset(match),
            str(probe.path),
        ]

    def parse(self, output: str) -> list[Entry]:
        return [Entry(line.lstrip("/")) for line in output.splitlines() if line.strip("/ ")][
            :MAX_NAMES
        ]


class Snap(SquashFs):
    kind, title = "snap", "squashfs image (a Snap package is one)"

    def offset(self, probe: Probe) -> int | None:
        return 0


class AppImage(SquashFs):
    kind, title = "appimage", "AppImage (type 2)"

    def offset(self, probe: Probe) -> int | None:
        return probe.elf_end if probe.elf_end and probe.head[8:11] == b"AI\x02" else None


def version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", text)[:3])


def innoextract_newest() -> tuple[int, ...] | None:
    """The newest Inno Setup the installed innoextract says it reads."""
    try:
        text = capture([tool("innoextract", "innoextract"), "--version"])
    except UnpackError:
        return None
    found = re.search(r"Inno Setup [\d.]+ to ([\d.]+)", text)
    return version_tuple(found[1]) if found else None


class Inno:
    kind, title, owner = "inno", "Inno Setup installer", "innoextract"
    LOADER = (RT_RCDATA, 11111)  # the loader's offset table
    HEADER = b"Inno Setup Setup Data ("

    def _version(self, probe: Probe, table: bytes) -> str | None:
        """The loader's table names where the setup data is; each number in it is tried."""
        tried = set()
        for at in range(len(table) - 3):
            offset = struct.unpack_from("<I", table, at)[0]
            if offset in tried or not 0 < offset < probe.size:
                continue
            tried.add(offset)
            head = probe.read(offset, 64)
            if head.startswith(self.HEADER):
                return head[len(self.HEADER) :].split(b")", 1)[0].decode("ascii", "replace")
        return None

    def detect(self, probe: Probe) -> Match | None:
        loader = probe.pe.resource(*self.LOADER) if probe.pe else None
        table = probe.read(loader.offset, min(loader.size, 128)) if loader else b""
        if not table.startswith(b"rDlPtS"):
            return None
        version = self._version(probe, table)
        match = Match(
            self.kind,
            self.title,
            self.owner,
            "Inno Setup's loader table (resource RCDATA 11111)",
            {"version": version},
        )
        if version:
            match.title += f" {version}"
        newest = innoextract_newest()
        if version and newest and version_tuple(version) > newest:
            match.owner = "Binary Refinery"
            match.details["refinery"] = True
            match.notes.append(
                f"innoextract here reads up to {'.'.join(map(str, newest))}: Binary Refinery (xtinno) takes this one"
            )
        return match

    def _command(self, probe: Probe, *options: str) -> list[str]:
        return [tool("innoextract", "innoextract"), *options, str(probe.path)]

    def route(self, probe: Probe, match: Match) -> str:
        if match.details.get("refinery"):
            return "Binary Refinery's xtinno (refinery_run.py)"
        return shown(self._command(probe, "--extract", "--silent", "--output-dir", "<dir>"))

    def list(self, probe: Probe, match: Match) -> Listing:
        if match.details.get("refinery"):
            return refinery_list("xtinno", probe)
        command = self._command(probe, "--list", "--quiet")
        rows = re.findall(r'^ - "(.*?)"', capture(command), re.MULTILINE)
        return Listing([Entry(row) for row in rows][:MAX_NAMES], command=command)

    def extract(self, probe: Probe, match: Match, out: Path, budget: int) -> list[str]:
        if not match.details.get("refinery"):
            try:
                run_into(
                    self._command(probe, "--extract", "--silent", "--output-dir", str(out)),
                    out,
                    budget,
                )
                return []
            except OverBudget:
                raise
            except UnpackError as exc:
                if any(out.iterdir()):
                    raise
                problem = str(exc)
        else:
            problem = ""
        done = refinery("xtinno", probe, out, budget)
        note = f"{done} file(s) by Binary Refinery (xtinno)"
        return [f"{note}; {problem}" if problem else note]


def refinery_python() -> str:
    """The interpreter of Binary Refinery's own environment (a uv tool of the suite)."""
    base = os.environ.get("UV_TOOL_DIR") or str(ROOT / ".runtime" / "uv-tools")
    for relative in ("bin/python", "Scripts/python.exe"):
        path = Path(base) / "binary-refinery" / relative
        if path.exists():
            return str(path)
    raise UnpackError("Binary Refinery is not installed (common/uv-tools.txt): rea-suite setup")


def refinery_list(unit: str, probe: Probe) -> Listing:
    command = [refinery_python(), "-I", str(HELPER), "list", unit, str(probe.path)]
    rows = json.loads(capture(command) or "[]")
    return Listing([Entry(row["path"], row["size"]) for row in rows][:MAX_NAMES], command=command)


def refinery(unit: str, probe: Probe, out: Path, budget: int, patterns: tuple | list = ()) -> int:
    """One unit of Binary Refinery over the file, its items written under `out` by our helper
    (which checks every path and counts the bytes); returns the number of files."""
    command = [
        refinery_python(),
        "-I",
        str(HELPER),
        "extract",
        unit,
        str(probe.path),
        str(out),
        "--budget",
        str(budget),
        *patterns,
    ]
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryFile() as log:
        try:
            bounded.run(command, out, log, EXTRACT_TIMEOUT, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise UnpackError(
                f"Binary Refinery's {unit} did not finish in {EXTRACT_TIMEOUT} seconds"
            ) from None
        except subprocess.CalledProcessError:
            log.seek(0)
            problem = last_line(log.read().decode("utf-8", "replace"))
            if problem == refinery_run.OVER_BUDGET:
                raise OverBudget() from None
            raise UnpackError(f"Binary Refinery's {unit} failed: {problem}") from None
        log.seek(0)
        return int(re.findall(rb"^files (\d+)$", log.read(), re.MULTILINE)[-1])


class RefineryKind:
    """A kind one unit of Binary Refinery reads."""

    kind = title = unit = ""
    owner = "Binary Refinery"

    def detect(self, probe: Probe) -> Match | None:
        evidence = self.evidence(probe)
        return Match(self.kind, self.title, self.owner, evidence) if evidence else None

    def evidence(self, probe: Probe) -> str | None:
        raise NotImplementedError

    def route(self, probe: Probe, match: Match) -> str:
        return f"Binary Refinery's {self.unit} (refinery_run.py)"

    def list(self, probe: Probe, match: Match) -> Listing:
        return refinery_list(self.unit, probe)

    def extract(self, probe: Probe, match: Match, out: Path, budget: int) -> list[str]:
        return [
            f"{refinery(self.unit, probe, out, budget)} file(s) by Binary Refinery ({self.unit})"
        ]


class AutoIt(RefineryKind):
    kind, title, unit = "autoit", "compiled AutoIt script", "a3x"

    def evidence(self, probe: Probe) -> str | None:
        if probe.pe and probe.pe.resource(RT_RCDATA, "SCRIPT"):
            return "the RCDATA resource SCRIPT"
        start = probe.overlay
        head = probe.read(start, 64 * 1024) if start is not None else probe.head[:64]
        return "AutoIt's script magic AU3!EA0" if b"AU3!EA0" in head else None


class Nuitka(RefineryKind):
    kind, title, unit = "nuitka", "Nuitka onefile executable", "xtnuitka"

    def evidence(self, probe: Probe) -> str | None:
        found = probe.pe.resource(RT_RCDATA, 27) if probe.pe else None
        if found and probe.read(found.offset, 2) == b"KA":
            return "the onefile payload (KA) in resource RCDATA 27"
        return None
