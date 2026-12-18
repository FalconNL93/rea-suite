"""STFS, the file system inside an Xbox 360 content package (xcontent.py opens one).

The volume is blocks of 4096 bytes after the package's header. Data blocks are numbered from 0;
hash tables sit between them and are not numbered. A table has 170 entries of 24 bytes: a SHA-1
and a 32-bit word.

- A level 0 table stands before each 170 data blocks. Its entry for a block holds the block's
  SHA-1; the word's low 24 bits name the next block of the same file (0xFFFFFF: the last), its
  top two bits the block's state. So the level 0 tables are also the allocation table.
- A level 1 table covers 170 level 0 tables, the level 2 table 170 level 1 tables. They exist
  only in a volume with more blocks than the level below covers (170, then 28900). An entry
  holds the SHA-1 of the table under it. The volume descriptor holds the top table's.
- A read-only volume (LIVE and PIRS packages) has each table once. A volume a console writes
  (CON: saves, profiles) has each table twice, side by side, so an update is made in the unused
  copy first. Bit 30 of the entry above says which copy is in use; for the top table, a bit of
  the volume descriptor does.

The file table is a chain of blocks with 64 entries of 64 bytes: the name, flags (the name's
length, 0x40 blocks in a row, 0x80 a directory), the block counts and the first block (24 bits,
little-endian), the parent directory's entry number (0xFFFF: the root), the size, two FAT
timestamps. Where the tables stand is Xenia Canary's arithmetic (stfs_container_device.cc,
BSD-3; facts), the layouts free60's STFS page.
"""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Iterator
from pathlib import Path

from rea_suite import containers
from rea_suite.containers import Entry, Tree
from rea_suite.text import printable

BLOCK = 0x1000
PER_TABLE = 170  # entries of a hash table; 170 * 170 = 28900 blocks under a level 1 table
HASH_ENTRY = 0x18
END_OF_CHAIN = 0xFFFFFF
FILE_ENTRY = 0x40
DIRECTORY, IN_A_ROW = 0x80, 0x40
ROOT = 0xFFFF
CHUNK_BLOCKS = 256  # a megabyte per read() chunk


def _u24(raw: bytes, at: int) -> int:
    return int.from_bytes(raw[at : at + 3], "little")


class StfsVolume:
    """One package's STFS volume, open for reading. Implements containers.Container."""

    format = "STFS"

    def __init__(self, path: Path, start: int, descriptor: bytes):
        if descriptor[0] != 0x24:
            raise ValueError(f"STFS volume descriptor of {descriptor[0]} bytes (0x24 expected)")
        flags = descriptor[2]
        self.start = start
        self.copies = 1 if flags & 1 else 2
        self.top_copy = (flags >> 1) & 1 if self.copies == 2 else 0
        self.table_blocks = struct.unpack_from("<H", descriptor, 3)[0]
        self.table_block = _u24(descriptor, 5)
        self.top_hash = descriptor[8:28]
        self.blocks, self.free_blocks = struct.unpack_from(">II", descriptor, 0x1C)
        self.levels = 1 + (self.blocks > PER_TABLE) + (self.blocks > PER_TABLE**2)
        self.size = path.stat().st_size
        self._f = path.open("rb")
        # hash tables read so far, by where they stand: the bytes, and the SHA-1 expected of them
        self._tables: dict[int, tuple[bytes, bytes]] = {}
        self._files: list[tuple[int, int]] = []  # first block and size, by Entry.ref
        self._tree: Tree | None = None

    def _read(self, block: int, size: int = BLOCK) -> bytes:
        """`size` bytes of the block that stands `block` blocks after the header."""
        offset = self.start + block * BLOCK
        if offset + size > self.size:
            raise ValueError(f"a block at 0x{offset:x} lies past the package's end")
        self._f.seek(offset)
        return self._f.read(size)

    def _data_at(self, block: int) -> int:
        """Where data block `block` stands: itself plus the hash tables in front of it."""
        at, covered = block, PER_TABLE
        for _ in range(3):
            at += (block + covered) // covered * self.copies
            if block < covered:
                break
            covered *= PER_TABLE
        return at

    def _table_at(self, block: int, level: int) -> int:
        """Where the table of `level` that covers data block `block` stands (its first copy)."""
        n = self.copies
        group = PER_TABLE + n  # a level 0 table with its blocks
        big_group = PER_TABLE**2 + (PER_TABLE + 1) * n  # a level 1 table with all under it
        if level == 2:
            return big_group
        if level == 1:
            return group if block < PER_TABLE**2 else block // PER_TABLE**2 * big_group + n
        if block < PER_TABLE:
            return 0
        at = block // PER_TABLE * group + (block // PER_TABLE**2 + 1) * n
        return at if block < PER_TABLE**2 else at + n

    def _hash_entry(self, block: int) -> tuple[bytes, int]:
        """A data block's SHA-1 and word, found from the top table down."""
        if block >= PER_TABLE**self.levels:
            raise ValueError(f"block {block} is outside the volume's {self.blocks} blocks")
        copy, expected = self.top_copy, self.top_hash
        for level in range(self.levels - 1, -1, -1):
            at = self._table_at(block, level) + copy
            if at not in self._tables:
                self._tables[at] = (self._read(at), expected)
            entry = (block // PER_TABLE**level) % PER_TABLE * HASH_ENTRY
            raw = self._tables[at][0][entry : entry + HASH_ENTRY]
            expected, word = raw[:20], int.from_bytes(raw[20:], "big")
            copy = (word >> 30) & 1 if self.copies == 2 else 0
        return expected, word

    def _chain(self, first: int, count: int, what: str) -> Iterator[int]:
        """The `count` blocks of a file, from its first, each named by the one before."""
        block = first
        for done in range(count):
            if block == END_OF_CHAIN:
                raise ValueError(f"{what}: its chain ends after {done} of {count} blocks")
            yield block
            block = self._hash_entry(block)[1] & 0xFFFFFF

    def _file_table(self) -> list[tuple[str, int, int, int, int]]:
        """Every entry in order: name, flags, first block, parent's entry number, size."""
        rows = []
        for block in self._chain(self.table_block, self.table_blocks, "the file table"):
            table = self._read(self._data_at(block))
            for at in range(0, BLOCK, FILE_ENTRY):
                raw = table[at : at + FILE_ENTRY]
                if raw[0] == 0:  # the rest of this block is unused
                    break
                name = raw[: min(raw[0x28] & 0x3F, 0x28)].decode("latin-1")
                parent, size = struct.unpack_from(">HI", raw, 0x32)
                rows.append((name, raw[0x28], _u24(raw, 0x2F), parent, size))
                if len(rows) > containers.MAX_ENTRIES:
                    raise ValueError(f"more than {containers.MAX_ENTRIES} entries")
        return rows

    def tree(self) -> Tree:
        if self._tree is not None:
            return self._tree
        found = Tree()
        rows = self._file_table()

        def path_of(index: int) -> str | None:
            """The entry's path, or None when a name on the way is unsafe or the parents loop."""
            parts, seen = [], set()
            while index != ROOT:
                if index in seen or index >= len(rows) or len(parts) > containers.MAX_DEPTH:
                    return None
                seen.add(index)
                name, flags, _, parent, _ = rows[index]
                if not containers.safe_name(name) or (parts and not flags & DIRECTORY):
                    return None
                parts.append(name)
                index = parent
            return "/".join(reversed(parts))

        for index, (name, flags, first, _, size) in enumerate(rows):
            path = path_of(index)
            if path is None:
                found.skipped.append(f"{printable(name)}: unsafe name or a parent that is none")
            elif flags & DIRECTORY:
                found.entries.append(Entry(path, 0, True))
            elif -(-size // BLOCK) > (self.size - self.start) // BLOCK:
                found.skipped.append(f"{printable(path)}: larger than the package")
            else:
                found.entries.append(Entry(path, size, False, len(self._files)))
                self._files.append((first, size))
        found.entries.sort(key=lambda e: e.path.lower())
        self._tree = found
        return found

    def read(self, entry: Entry) -> Iterator[bytes]:
        first, left = self._files[entry.ref]
        parts: list[bytes] = []
        for block in self._chain(first, -(-left // BLOCK), printable(entry.path)):
            parts.append(self._read(self._data_at(block), min(left, BLOCK)))
            left -= len(parts[-1])
            if len(parts) == CHUNK_BLOCKS:
                yield b"".join(parts)
                parts = []
        if parts:
            yield b"".join(parts)

    def verify(self) -> dict:
        """Every file's blocks and the hash tables above them against their SHA-1; what differs.
        The package's signature (over the header, which holds the top table's hash) is not read."""
        bad: list[str] = []
        checked = 0
        chains = [(self.table_block, self.table_blocks, "the file table")]
        for entry in self.tree().entries:
            if not entry.is_dir:
                first, size = self._files[entry.ref]
                chains.append((first, -(-size // BLOCK), printable(entry.path)))
        for first, count, what in chains:
            try:
                for block in self._chain(first, count, what):
                    wanted = self._hash_entry(block)[0]
                    checked += 1
                    if hashlib.sha1(self._read(self._data_at(block))).digest() != wanted:
                        bad.append(f"{what}: block {block}")
            except ValueError as exc:
                bad.append(str(exc))
        for at, (table, wanted) in sorted(self._tables.items()):
            if hashlib.sha1(table).digest() != wanted:
                bad.append(f"the hash table at block {at} after the header")
        return {"blocks_checked": checked, "tables_checked": len(self._tables), "bad": bad}

    def describe(self) -> dict:
        return {
            "volume": "read-only (each hash table once)"
            if self.copies == 1
            else "read/write (each hash table twice)",
            "volume_offset": f"0x{self.start:x}",
            "blocks": self.blocks,
            "free_blocks": self.free_blocks,
            "hash_levels": self.levels,
            "file_table_block": self.table_block,
            "file_table_blocks": self.table_blocks,
            "top_hash": self.top_hash.hex(),
            "package_bytes": self.size,
        }

    def close(self) -> None:
        self._f.close()
