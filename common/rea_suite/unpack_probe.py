"""What `rea-suite unpack` reads from a file to tell its kind: the first and last bytes, and for a
PE or ELF image the few header facts detection needs (section names, where the image ends and
the appended data starts, the names of the resources).

Nothing here loads the file: every read is a seek and a bounded read, and every table has a cap,
so a 20 GB installer or a crafted header costs the same as a small one. Layouts: Microsoft's PE
format documentation, the ELF specification. The end of an ELF image is computed as AppImage's
runtime does (MIT): the larger of the end of the section header table and of the last section.
"""

from __future__ import annotations

import mmap
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Self

HEAD = 64 * 1024
TAIL = 64 * 1024
# The most bytes one search walks: larger than any runtime image (Node, Deno, Bun: about 100 MB).
SCAN_LIMIT = 512 * 1024 * 1024
MAX_SECTIONS = 96  # the PE format's own limit
MAX_RESOURCES = 4096
RT_RCDATA = 10


@dataclass(frozen=True)
class Section:
    name: str
    offset: int
    size: int
    rva: int


@dataclass(frozen=True)
class Resource:
    """One resource by its type and name (a number or a string), where its bytes are in the file."""

    type: int | str
    name: int | str
    offset: int
    size: int


@dataclass
class Pe:
    sections: list[Section] = field(default_factory=list)
    resources: list[Resource] = field(default_factory=list)
    # Where the image's last section ends: appended data (the overlay) starts here.
    overlay: int = 0
    # The certificate table (file offset, size), (0, 0) without one.
    signature: tuple[int, int] = (0, 0)

    def section(self, name: str) -> Section | None:
        return next((s for s in self.sections if s.name == name), None)

    def resource(self, type_: int | str, name: int | str) -> Resource | None:
        return next((r for r in self.resources if r.type == type_ and r.name == name), None)


@dataclass
class Probe:
    path: Path
    size: int
    head: bytes
    tail: bytes
    pe: Pe | None = None
    # Where an ELF image ends, None for another kind of file.
    elf_end: int | None = None

    def read(self, offset: int, size: int) -> bytes:
        """At most `size` bytes at `offset`; fewer (or none) past the end of the file."""
        if offset < 0 or offset >= self.size or size <= 0:
            return b""
        with self.path.open("rb") as file:
            file.seek(offset)
            return file.read(size)

    def find(self, needle: bytes, start: int = 0, end: int | None = None) -> int:
        """The offset of `needle` between start and end, -1 if absent; SCAN_LIMIT bytes at most."""
        end = self.size if end is None else min(end, self.size)
        end = min(end, start + SCAN_LIMIT)
        if start >= end:
            return -1
        with (
            self.path.open("rb") as file,
            mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as m,
        ):
            return m.find(needle, start, end)

    @property
    def overlay(self) -> int | None:
        """Where data appended to the executable image starts, None if there is none."""
        end = self.pe.overlay if self.pe else self.elf_end
        return end if end and end < self.size else None


def probe(path: Path) -> Probe:
    size = path.stat().st_size
    with path.open("rb") as file:
        head = file.read(HEAD)
        file.seek(max(0, size - TAIL))
        tail = file.read(TAIL)
        found = Probe(path, size, head, tail)
        if head[:2] == b"MZ":
            found.pe = _pe(file, size, head)
        elif head[:4] == b"\x7fELF":
            found.elf_end = _elf_end(file, size, head)
    return found


def _at(file, size: int, offset: int, count: int) -> bytes:
    if offset < 0 or offset + count > size:
        return b""
    file.seek(offset)
    return file.read(count)


def _pe(file, size: int, head: bytes) -> Pe | None:
    """Sections, overlay, certificate table and resource names; None if it is not a PE image."""
    if len(head) < 0x40:
        return None
    coff = struct.unpack_from("<I", head, 0x3C)[0] + 4
    header = _at(file, size, coff - 4, 24)
    if header[:4] != b"PE\0\0":
        return None
    count, optional_size = struct.unpack_from("<H", header, 6)[0], struct.unpack_from("<H", header, 20)[0]  # fmt: skip
    optional = _at(file, size, coff + 20, optional_size)
    table = _at(file, size, coff + 20 + optional_size, 40 * min(count, MAX_SECTIONS))
    pe = Pe()
    for at in range(0, len(table), 40):
        name = table[at : at + 8].rstrip(b"\0").decode("latin-1")
        _, rva, raw_size, raw = struct.unpack_from("<IIII", table, at + 8)
        pe.sections.append(Section(name, raw, raw_size, rva))
    pe.overlay = max((s.offset + s.size for s in pe.sections if s.size), default=0)
    # The data directories follow 96 bytes (PE32) or 112 bytes (PE32+) of the optional header.
    directories = 112 if optional[:2] == b"\x0b\x02" else 96
    if len(optional) >= directories + 8 * 5:
        resources_rva = struct.unpack_from("<I", optional, directories + 8 * 2)[0]
        pe.signature = struct.unpack_from("<II", optional, directories + 8 * 4)
        base = _offset(pe, resources_rva)
        if resources_rva and base is not None:
            _resources(file, size, pe, base)
    return pe


def _offset(pe: Pe, rva: int) -> int | None:
    for s in pe.sections:
        if s.rva <= rva < s.rva + s.size:
            return s.offset + rva - s.rva
    return None


def _entries(file, size: int, base: int, directory: int) -> list[tuple[int | str, int]]:
    """A resource directory's entries: the name (a number or a string) and the offset it names."""
    header = _at(file, size, base + directory, 16)
    if len(header) < 16:
        return []
    named, numbered = struct.unpack_from("<HH", header, 12)
    rows = _at(file, size, base + directory + 16, 8 * min(named + numbered, MAX_RESOURCES))
    found = []
    for at in range(0, len(rows), 8):
        name, target = struct.unpack_from("<II", rows, at)
        if name & 0x80000000:
            where = base + (name & 0x7FFFFFFF)
            length = struct.unpack("<H", _at(file, size, where, 2) or b"\0\0")[0]
            name = _at(file, size, where + 2, 2 * length).decode("utf-16-le", "replace")
        found.append((name, target))
    return found


def _resources(file, size: int, pe: Pe, base: int) -> None:
    """Three levels: type, name, language. The first language of each name is kept."""
    for type_, names in _entries(file, size, base, 0):
        if not names & 0x80000000:
            continue
        for name, languages in _entries(file, size, base, names & 0x7FFFFFFF):
            if not languages & 0x80000000 or len(pe.resources) >= MAX_RESOURCES:
                continue
            leaf = _entries(file, size, base, languages & 0x7FFFFFFF)
            if not leaf or leaf[0][1] & 0x80000000:
                continue
            data = _at(file, size, base + leaf[0][1], 8)
            if len(data) < 8:
                continue
            rva, length = struct.unpack("<II", data)
            offset = _offset(pe, rva)
            if offset is not None:
                pe.resources.append(Resource(type_, name, offset, length))


def _elf_end(file, size: int, head: bytes) -> int | None:
    """The larger of the end of the section header table and the end of the last section."""
    if len(head) < 64 or head[4] not in (1, 2) or head[5] not in (1, 2):
        return None
    order = "<" if head[5] == 1 else ">"
    if head[4] == 2:
        table = struct.unpack_from(order + "Q", head, 0x28)[0]
        entry, count = struct.unpack_from(order + "HH", head, 0x3A)
        where, layout = 0x18, "QQ"
    else:
        table = struct.unpack_from(order + "I", head, 0x20)[0]
        entry, count = struct.unpack_from(order + "HH", head, 0x2E)
        where, layout = 0x10, "II"
    if not table or not count:
        return None
    end = table + entry * count
    last = _at(file, size, table + entry * (count - 1), entry)
    if len(last) >= where + struct.calcsize(layout):
        offset, length = struct.unpack_from(order + layout, last, where)
        end = max(end, offset + length)
    return end if end <= size else None


@dataclass(frozen=True)
class Part:
    """A run of the file's bytes that is a file of its own (a container, an embedded package)."""

    name: str
    offset: int
    size: int


class Slice:
    """A part of a file as a read-only, seekable file of its own (what zipfile needs)."""

    def __init__(self, path: Path, offset: int, size: int) -> None:
        self._file = path.open("rb")
        self._start, self._size, self._at = offset, size, 0

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._at

    def seek(self, offset: int, whence: int = 0) -> int:
        base = (0, self._at, self._size)[whence]
        self._at = max(0, min(self._size, base + offset))
        return self._at

    def read(self, count: int = -1) -> bytes:
        left = self._size - self._at
        count = left if count < 0 else min(count, left)
        self._file.seek(self._start + self._at)
        data = self._file.read(count)
        self._at += len(data)
        return data

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
