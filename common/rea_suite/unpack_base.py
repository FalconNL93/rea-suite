"""What every kind of `rea-suite unpack` shares: the interface (`Unpacker`: detect, list,
extract), what detection and a listing give back, and how an owner's program is run.

A program gets the target as an argument and reads it as data: nothing here starts the target.
A listing command has a time limit. An extracting command also has a limit on what it writes:
it is stopped, with its children, when its folder grows past the budget (bounded.py).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from rea_suite import archive, bounded
from rea_suite.text import printable
from rea_suite.unpack_probe import Part, Probe, Slice

ROOT = Path(__file__).resolve().parents[2]
LIST_TIMEOUT = 300  # seconds
EXTRACT_TIMEOUT = 2 * 60 * 60
MAX_NAMES = 100_000  # the most entries one listing keeps
COPY = 1024 * 1024


class UnpackError(Exception):
    """A person's mistake, a tool that is missing or a tool's refusal, shown as one line."""


class OverBudget(UnpackError):
    """The content is larger than --max-size allows: the whole run stops."""

    def __init__(self) -> None:
        super().__init__("stopped: more than --max-size allows (what was written stays)")


@dataclass(frozen=True)
class Entry:
    path: str
    size: int | None = None  # None: the owner's listing does not give it


@dataclass
class Match:
    """What detection found: the kind, why, and what the kind's class needs later."""

    kind: str
    title: str
    owner: str
    evidence: str
    details: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


@dataclass
class Listing:
    entries: list[Entry] = field(default_factory=list)
    # The owner's own report, when it gives no plain list of files (REA's Evidence).
    text: str = ""
    command: list[str] | None = None


class Unpacker(Protocol):
    """One kind of installer or wrapped executable."""

    kind: str

    def detect(self, probe: Probe) -> Match | None: ...

    def route(self, probe: Probe, match: Match) -> str:
        """The command or reader that extracts it, for a person to read."""
        ...

    def list(self, probe: Probe, match: Match) -> Listing: ...

    def extract(self, probe: Probe, match: Match, out: Path, budget: int) -> list[str]:
        """Writes the content under `out` (an empty folder), at most `budget` bytes; returns
        notes for the person (a warning of the tool, a file that was not there)."""
        ...


def tool(program: str, package: str) -> str:
    found = shutil.which(program)
    if not found:
        raise UnpackError(f"{program} is not installed ({package}): rea-suite setup")
    return found


def seven_zip() -> str:
    found = archive.seven_zip()
    if not found:
        raise UnpackError("7-Zip is not installed (7zip): rea-suite setup")
    return found


def tree_size(root: Path) -> int:
    """The bytes of every file under root; links are counted as links, never followed."""
    total = 0
    for folder, _, names in os.walk(root):
        for name in names:
            try:
                total += os.lstat(os.path.join(folder, name)).st_size
            except OSError:
                pass
    return total


def last_line(text: str) -> str:
    """What a tool said went wrong: REA's `message:` line, else the last line."""
    lines = [line.strip() for line in text.strip().splitlines() if line.strip()]
    said = next((line for line in lines if line.startswith("message:")), lines[-1] if lines else "")
    return printable(said, 400) if said else "no message"


def capture(command: list[str], ok: tuple[int, ...] = (0,)) -> str:
    """A listing command's output. The target is an argument, never the program."""
    try:
        done = subprocess.run(
            command,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=LIST_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise UnpackError(
            f"{Path(command[0]).name} did not finish in {LIST_TIMEOUT} seconds"
        ) from None
    text = done.stdout.decode("utf-8", "replace")
    if done.returncode not in ok:
        problem = last_line(done.stderr.decode("utf-8", "replace") or text)
        raise UnpackError(f"{Path(command[0]).name} failed: {problem}")
    return text


def run_into(
    command: list[str], out: Path, budget: int, ok: tuple[int, ...] = (0,), make: bool = True
) -> int:
    """An extracting command, stopped when `out` grows past `budget` bytes or the time is up.
    Returns the exit code (one of `ok`). `make=False`: the command makes `out` itself."""

    def watch() -> None:
        if tree_size(out) > budget:
            raise OverBudget()

    if make:
        out.mkdir(parents=True, exist_ok=True)
    cwd = out if make else out.parent
    code = 0
    with tempfile.TemporaryFile() as log:
        try:
            bounded.run(command, cwd, log, EXTRACT_TIMEOUT, watch=watch, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise UnpackError(
                f"{Path(command[0]).name} did not finish in {EXTRACT_TIMEOUT} seconds"
            ) from None
        except subprocess.CalledProcessError as exc:
            code = exc.returncode
            if code not in ok:
                log.seek(0)
                problem = last_line(log.read().decode("utf-8", "replace"))
                raise UnpackError(f"{Path(command[0]).name} failed: {problem}") from None
    watch()
    return code


def copy_part(probe: Probe, part: Part, target: Path) -> None:
    with Slice(probe.path, part.offset, part.size) as source, target.open("wb") as out:
        while chunk := source.read(COPY):
            out.write(chunk)


def shown(command: list[str]) -> str:
    return subprocess.list2cmdline([Path(command[0]).name, *command[1:]])


def zip_has(probe: Probe, wanted) -> bool:
    try:
        with zipfile.ZipFile(probe.path) as packed:
            return any(wanted(name) for name in packed.namelist()[:MAX_NAMES])
    except (zipfile.BadZipFile, OSError, ValueError):
        return False
