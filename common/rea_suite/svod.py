"""SVOD, the volume of a Games on Demand package: a disc's XDVDFS file system cut into data files.

A Games on Demand game is a header file (an XContent package, xcontent.py) and beside it a folder
named after it with `.data` added, holding `Data0000`, `Data0001`, ... On a console's drive:
`Content/0000000000000000/<title id>/00007000/<name>` and `<name>.data/`.

A data file holds 0x14388 sectors of 2048 bytes, the last file fewer. It starts with a level 1
hash table (4096 bytes); a level 0 hash table stands before each 0x198 sectors. A sector of the
file system is found by counting from the volume's first: minus twice the descriptor's start
block, plus 2 in the "enhanced GDF" layout. Four layouts are told apart by a descriptor flag and
by where the first data file holds the XDVDFS volume descriptor (LAYOUTS). All of this is Xenia
Canary's svod_container_device.cc (BSD-3; read for facts). The hash tables are not checked.
"""

from __future__ import annotations

import re
from pathlib import Path

from rea_suite import xdvdfs

SECTOR = xdvdfs.SECTOR
TABLE = 0x1000
SECTORS_PER_TABLE = 0x198
SECTORS_PER_FILE = 0x14388
ENHANCED_GDF = 0x40  # the descriptor's feature flag
DATA_FILE = re.compile(r"data(\d{4})", re.IGNORECASE)
# name; needs the enhanced GDF flag; where the first data file holds the XDVDFS volume
# descriptor; sectors added to every sector number; bytes added to every offset
LAYOUTS = (
    ("enhanced GDF", True, 0x2000, 2, 0),
    ("XSF (a converted disc image)", False, 0x12000, 0, 0),
    ("data files", False, 0x2000, 0, 0),
    ("single file", False, 0xD000, 0, 0xB000),
)


def locate(folder: Path) -> tuple[Path, Path]:
    """The header file and the data folder of the one game a folder holds. The folder is the
    `.data` folder itself, or the one with the header file and the `.data` folder in it."""
    if folder.name.lower().endswith(".data") and folder.with_name(folder.name[:-5]).is_file():
        return folder.with_name(folder.name[:-5]), folder
    games = [d for d in sorted(folder.glob("*.data")) if d.with_name(d.name[:-5]).is_file()]
    if len(games) != 1:
        raise ValueError(
            f"{folder.name}: {len(games)} Games on Demand packages in this folder"
            " (a header file with its <name>.data folder beside it); name the header file"
        )
    return games[0].with_name(games[0].name[:-5]), games[0]


def data_files(folder: Path, count: int) -> list[Path]:
    """Data0000 to Data<count - 1>, every one there."""
    if not folder.is_dir():
        raise ValueError(f"no data folder {folder.name} beside the header file")
    found = {int(m[1]): p for p in folder.iterdir() if (m := DATA_FILE.fullmatch(p.name))}
    if sorted(found) != list(range(count)) or not found:
        raise ValueError(
            f"{folder.name}: the header names {count} data files, the folder holds {len(found)}"
        )
    return [found[i] for i in range(count)]


class SvodVolume(xdvdfs.Xdvdfs):
    """One game's data files, open for reading. Implements containers.Container."""

    format = "SVOD"

    def __init__(self, folder: Path, descriptor: bytes, count: int):
        if descriptor[0] != 0x24:
            raise ValueError(f"SVOD volume descriptor of {descriptor[0]} bytes (0x24 expected)")
        self.features = descriptor[0x18]
        self.start_block = int.from_bytes(descriptor[0x1C:0x1F], "little")
        self._paths = data_files(folder, count)
        self._sizes = [p.stat().st_size for p in self._paths]
        self._files = [p.open("rb") for p in self._paths]
        try:
            self._mount(self._find_layout())
        except ValueError:
            self.close()
            raise

    def _find_layout(self) -> bytes:
        """Set the layout whose place in the first data file holds the volume descriptor."""
        enhanced = bool(self.features & ENHANCED_GDF)
        for name, flagged, at, shift, base in LAYOUTS:
            if flagged != enhanced or at + SECTOR > self._sizes[0]:
                continue
            self._files[0].seek(at)
            descriptor = self._files[0].read(SECTOR)
            if descriptor[:20] == xdvdfs.MAGIC:
                self.layout, self.shift, self.base = name, shift, base
                return descriptor
        raise ValueError("no XDVDFS volume descriptor where an SVOD layout keeps it")

    def _locate(self, sector: int) -> tuple[int, int]:
        """The data file and the offset in it of a sector of the file system."""
        block = sector - 2 * self.start_block + self.shift
        if block < 0:
            raise ValueError(f"sector {sector} lies before the volume's first")
        index, inside = divmod(block, SECTORS_PER_FILE)
        tables = 1 + (inside // SECTORS_PER_TABLE + 1)  # the level 1 table, the level 0 tables
        return index, tables * TABLE + inside * SECTOR + self.base

    def _holds(self, sector: int, size: int) -> bool:
        if size == 0:
            return True
        try:
            index, offset = self._locate(sector + (size - 1) // SECTOR)
        except ValueError:
            return False
        return index < len(self._files) and offset + (size - 1) % SECTOR + 1 <= self._sizes[index]

    def _read_sectors(self, sector: int, size: int) -> bytes:
        parts, left = [], size
        while left > 0:
            index, offset = self._locate(sector)
            # as far as the sectors lie in a row: to the next hash table
            run = (
                SECTORS_PER_TABLE - (sector - 2 * self.start_block + self.shift) % SECTORS_PER_TABLE
            )
            want = min(left, run * SECTOR)
            if index >= len(self._files) or offset + want > self._sizes[index]:
                raise ValueError(f"sector {sector} lies past the end of the data files")
            self._files[index].seek(offset)
            parts.append(self._files[index].read(want))
            sector += run
            left -= want
        return b"".join(parts)

    def describe(self) -> dict:
        return {
            "layout": self.layout,
            "data_files": len(self._files),
            "data_bytes": sum(self._sizes),
            "start_block": self.start_block,
            "features": hex(self.features),
            "root_sector": self.root_sector,
            "root_size": self.root_size,
        }

    def close(self) -> None:
        for f in self._files:
            f.close()
