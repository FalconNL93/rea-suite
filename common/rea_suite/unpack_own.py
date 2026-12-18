"""The kinds this repository reads itself, because no tool of the suite opens them: a WiX Burn
bundle, the package in a Squirrel or Velopack Setup.exe, a ClickOnce deployment and a pbzx
stream. The formats are in wixburn.py, squirrelpkg.py, clickonce.py and pbzx.py; the classes
here give them the interface of every other kind.
"""

from __future__ import annotations

import contextlib
import shutil
import zipfile
from collections.abc import Iterator
from pathlib import Path

from rea_suite import clickonce, containers, pbzx, squirrelpkg, wixburn
from rea_suite.unpack_base import (
    COPY,
    MAX_NAMES,
    Entry,
    Listing,
    Match,
    OverBudget,
    UnpackError,
    copy_part,
)
from rea_suite.unpack_probe import Part, Probe, Slice


class OwnKind:
    owner = "rea-suite"
    kind = title = reader = ""

    def route(self, probe: Probe, match: Match) -> str:
        return f"rea-suite's own reader ({self.reader})"


class PartsKind(OwnKind):
    """A file that carries other files as plain runs of bytes: each is copied out."""

    def parts(self, probe: Probe, match: Match) -> list[Part]:
        raise NotImplementedError

    def list(self, probe: Probe, match: Match) -> Listing:
        return Listing([Entry(part.name, part.size) for part in self.parts(probe, match)])

    def extract(self, probe: Probe, match: Match, out: Path, budget: int) -> list[str]:
        parts = self.parts(probe, match)
        if sum(part.size for part in parts) > budget:
            raise OverBudget()
        out.mkdir(parents=True, exist_ok=True)
        for part in parts:
            copy_part(probe, part, containers.target(out, part.name))
        return []


class WixBurn(PartsKind):
    kind, title, reader = "wix-burn", "WiX Burn bundle", "wixburn.py"

    def detect(self, probe: Probe) -> Match | None:
        if not wixburn.is_bundle(probe):
            return None
        try:
            bundle = wixburn.read(probe)
        except wixburn.BurnError as exc:
            return Match(
                self.kind, self.title, self.owner, "the section .wixburn", notes=[str(exc)]
            )
        notes = [
            "the containers are cabinets: --deep opens them (cabextract); the packages are in the attached ones"
        ]
        if bundle["version"] != wixburn.VERSION:
            notes.append(f"section version {bundle['version']}, read as version {wixburn.VERSION}")
        details = {key: bundle[key] for key in ("bundle_id", "version", "containers")}
        return Match(
            self.kind,
            self.title,
            self.owner,
            f"the section .wixburn, {bundle['containers']} container(s)",
            details,
            notes,
        )

    def parts(self, probe: Probe, match: Match) -> list[Part]:
        try:
            return wixburn.read(probe)["parts"]
        except wixburn.BurnError as exc:
            raise UnpackError(str(exc)) from None


class Velopack(PartsKind):
    kind, title, reader = "velopack", "Velopack Setup.exe", "squirrelpkg.py"

    def detect(self, probe: Probe) -> Match | None:
        part = squirrelpkg.velopack(probe)
        if part is None:
            return None
        return Match(
            self.kind,
            self.title,
            self.owner,
            f"the bundle record names a .nupkg at {part.offset:#x}",
            {"offset": part.offset, "size": part.size},
            ["the .nupkg is a zip: --deep opens it; the application is under lib/"],
        )

    def parts(self, probe: Probe, match: Match) -> list[Part]:
        return [Part("package.nupkg", match.details["offset"], match.details["size"])]


def zip_entries(packed: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    return [info for info in packed.infolist()[:MAX_NAMES] if not info.is_dir()]


def unzip(packed: zipfile.ZipFile, out: Path, budget: int) -> int:
    """Every file of the zip under `out`; each path checked, the bytes written counted."""
    written = 0
    for info in zip_entries(packed):
        target = containers.target(out, info.filename.replace("\\", "/").strip("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        with packed.open(info) as source, target.open("wb") as file:
            while chunk := source.read(COPY):
                written += len(chunk)
                if written > budget:
                    raise OverBudget()
                file.write(chunk)
    return written


class Squirrel(OwnKind):
    kind, title, reader = "squirrel", "Squirrel Setup.exe", "squirrelpkg.py"

    def detect(self, probe: Probe) -> Match | None:
        part = squirrelpkg.squirrel(probe)
        if part is None:
            return None
        return Match(
            self.kind,
            self.title,
            self.owner,
            "a zip in the resource DATA 131",
            {"offset": part.offset, "size": part.size},
            ["the zip holds Update.exe, RELEASES and the .nupkg: --deep opens the .nupkg"],
        )

    @contextlib.contextmanager
    def _zip(self, probe: Probe, match: Match) -> Iterator[zipfile.ZipFile]:
        with Slice(probe.path, match.details["offset"], match.details["size"]) as part:
            try:
                with zipfile.ZipFile(part) as packed:
                    yield packed
            except (zipfile.BadZipFile, ValueError) as exc:
                raise UnpackError(f"the zip in the resource: {exc}") from None

    def list(self, probe: Probe, match: Match) -> Listing:
        with self._zip(probe, match) as packed:
            return Listing([Entry(info.filename, info.file_size) for info in zip_entries(packed)])

    def extract(self, probe: Probe, match: Match, out: Path, budget: int) -> list[str]:
        with self._zip(probe, match) as packed:
            unzip(packed, out, budget)
        return []


class ClickOnce(OwnKind):
    kind, title, reader = "clickonce", "ClickOnce manifest", "clickonce.py"

    def detect(self, probe: Probe) -> Match | None:
        if probe.size > clickonce.MAX_MANIFEST or not clickonce.looks_like(probe.head):
            return None
        try:
            manifest = clickonce.read(probe.path.read_bytes())
        except (clickonce.ClickOnceError, OSError):
            return None
        if manifest.kind == "application" and not manifest.files:
            return None  # a side-by-side manifest of an ordinary program
        notes = [
            "the files are beside the manifest, with .deploy where the publisher added it; nothing is fetched"
        ]
        if manifest.provider:
            notes.append(f"served from {manifest.provider}")
        details = {"manifest": manifest.kind, "name": manifest.name, "version": manifest.version}
        return Match(
            self.kind,
            f"ClickOnce {manifest.kind} manifest",
            self.owner,
            f"an asm.v1 assembly manifest, {manifest.kind}",
            details,
            notes,
        )

    def _rows(self, probe: Probe) -> list[tuple[str, int | None, Path | None]]:
        try:
            return clickonce.files(probe.path)[1]
        except clickonce.ClickOnceError as exc:
            raise UnpackError(str(exc)) from None

    def list(self, probe: Probe, match: Match) -> Listing:
        return Listing(
            [
                Entry(path if source else f"{path} (not on disk)", size)
                for path, size, source in self._rows(probe)
            ]
        )

    def extract(self, probe: Probe, match: Match, out: Path, budget: int) -> list[str]:
        notes, written = [], 0
        for path, _, source in self._rows(probe):
            if source is None:
                notes.append(f"not on disk: {path}")
                continue
            written += source.stat().st_size
            if written > budget:
                raise OverBudget()
            target = containers.target(out, path)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        return notes


class Pbzx(OwnKind):
    kind, title, reader = "pbzx", "pbzx stream (the Payload of a macOS package)", "pbzx.py"

    def detect(self, probe: Probe) -> Match | None:
        if probe.head[:4] != pbzx.MAGIC:
            return None
        return Match(
            self.kind,
            self.title,
            self.owner,
            "pbzx at the start",
            notes=["unpacks to a cpio archive: --deep opens it (7-Zip)"],
        )

    def _name(self, probe: Probe) -> str:
        return probe.path.name + ".cpio"

    def list(self, probe: Probe, match: Match) -> Listing:
        return Listing([Entry(self._name(probe))])

    def extract(self, probe: Probe, match: Match, out: Path, budget: int) -> list[str]:
        out.mkdir(parents=True, exist_ok=True)
        try:
            with probe.path.open("rb") as source, (out / self._name(probe)).open("wb") as target:
                pbzx.unpack(source, target, budget)
        except pbzx.TooLarge:
            raise OverBudget() from None
        except pbzx.PbzxError as exc:
            raise UnpackError(str(exc)) from None
        return []
