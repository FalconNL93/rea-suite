"""XUIZ (.xzp), the Xbox 360's archive of a user interface: scenes (.xur), pictures and sounds, as one
file or as a resource in an XEX. A reader behind containers.py, so it lists and extracts like a disc.

Layout, big-endian: "XUIZ", version (1), two u32 that the reader does not know, u32 length of the
file table, u16 number of files. Each file: u32 size, u32 offset from the end of the table, u8 length
of the name in characters, the name in UTF-16 with backslashes.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator
from pathlib import Path

from rea_suite import containers
from rea_suite.text import printable

MAGIC = b"XUIZ"
VERSION = 1
_HEAD = struct.Struct(">4sIIIIH")
_FILE = struct.Struct(">IIB")


class Xuiz:
    """containers.Container over an XUIZ archive in memory (an archive holds a few MB)."""

    format = "XUIZ"

    def __init__(self, data: bytes) -> None:
        if data[:4] != MAGIC:
            raise ValueError("no XUIZ archive (its first bytes are not XUIZ)")
        if len(data) < _HEAD.size:
            raise ValueError("the XUIZ header is cut off")
        _, self.version, _, _, _, self.count = _HEAD.unpack_from(data)
        if self.version != VERSION:
            raise ValueError(f"XUIZ version {self.version}; the reader knows version {VERSION}")
        self.data = data

    def tree(self) -> containers.Tree:
        tree = containers.Tree()
        found = []
        at = _HEAD.size
        for _ in range(self.count):
            if at + _FILE.size > len(self.data):
                raise ValueError("the XUIZ file table is cut off")
            size, offset, length = _FILE.unpack_from(self.data, at)
            at += _FILE.size
            name = self.data[at : at + 2 * length].decode("utf-16-be", "replace")
            at += 2 * length
            found.append((name.replace("\\", "/"), size, offset))
        folders: dict[str, None] = {}
        files = []
        for name, size, offset in found:
            parts = name.split("/")
            if not all(containers.safe_name(p) for p in parts):
                tree.skipped.append(f"{printable(name)}: unsafe name")
            elif at + offset + size > len(self.data):
                tree.skipped.append(f"{printable(name)}: its bytes are outside the archive")
            else:
                for n in range(1, len(parts)):
                    folders["/".join(parts[:n])] = None
                files.append(containers.Entry(name, size, False, at + offset))
        tree.entries = [containers.Entry(f, 0, True) for f in folders] + files
        return tree

    def read(self, entry: containers.Entry) -> Iterator[bytes]:
        yield self.data[entry.ref : entry.ref + entry.size]

    def describe(self) -> dict:
        return {"version": self.version}

    def close(self) -> None:
        self.data = b""


def open_archive(path: Path) -> Xuiz:
    return Xuiz(path.read_bytes())
