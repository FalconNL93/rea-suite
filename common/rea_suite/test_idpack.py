"""idpack: a pk3 folder, a Quake PAK and the three WAD kinds built here, read back."""

from __future__ import annotations

import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from rea_suite import idpack
from rea_suite.idpack import IdPackError


def pk3(path: Path, files: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, content in files.items():
            z.writestr(name, content)
    return path


def pak(files: dict[str, bytes]) -> bytes:
    body, rows = b"", b""
    for name, content in files.items():
        rows += struct.pack("<56sii", name.encode(), 12 + len(body), len(content))
        body += content
    return b"PACK" + struct.pack("<ii", 12 + len(body), len(rows)) + body + rows


def doom_wad(lumps: list[tuple[str, bytes]], magic: bytes = b"PWAD") -> bytes:
    body, rows = b"", b""
    for name, content in lumps:
        rows += struct.pack("<ii8s", 12 + len(body), len(content), name.encode())
        body += content
    return magic + struct.pack("<ii", len(lumps), 12 + len(body)) + body + rows


def quake_wad(lumps: list[tuple[str, int, bytes]], magic: bytes) -> bytes:
    body, rows = b"", b""
    for name, kind, content in lumps:
        rows += struct.pack("<iiiBB2x16s", 12 + len(body), len(content), len(content), kind, 0, name.encode())  # fmt: skip
        body += content
    return magic + struct.pack("<ii", len(lumps), 12 + len(body)) + body + rows


class Pk3Test(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)
        pk3(self.folder / "pak0.pk3", {"maps/a.bsp": b"old map", "scripts/a.shader": b"shader"})
        pk3(self.folder / "Pak1.PK3", {"MAPS/A.bsp": b"new map", "sound/x.wav": b"wav"})
        pk3(self.folder / "zz_mod.iwd", {"sound/x.wav": b"mod wav"})
        (self.folder / "readme.txt").write_text("not an archive")

    def test_a_folder_loads_by_name_whatever_the_case(self) -> None:
        names = [p.name for p in idpack.load_order(self.folder)]
        self.assertEqual(names, ["pak0.pk3", "Pak1.PK3", "zz_mod.iwd"])

    def test_a_later_archive_overrides_an_earlier_one_case_blind(self) -> None:
        archives = idpack.load_order(self.folder)
        entries = {e.name.lower(): e for e in idpack.pk3_entries(archives)}
        self.assertEqual(sorted(entries), ["maps/a.bsp", "scripts/a.shader", "sound/x.wav"])
        self.assertEqual(entries["maps/a.bsp"].archive, "Pak1.PK3")
        self.assertEqual(entries["maps/a.bsp"].overrides, ["pak0.pk3"])
        self.assertEqual(idpack.pk3_read(archives, entries["maps/a.bsp"]), b"new map")
        self.assertEqual(idpack.pk3_read(archives, entries["sound/x.wav"]), b"mod wav")
        self.assertEqual(len(idpack.pk3_all(archives)), 5)

    def test_one_file_is_read_alone(self) -> None:
        archives = idpack.load_order(self.folder / "pak0.pk3")
        self.assertEqual([e.name for e in idpack.pk3_entries(archives)], ["maps/a.bsp", "scripts/a.shader"])  # fmt: skip

    def test_a_file_that_is_no_zip_is_refused(self) -> None:
        bad = self.folder / "bad.pk3"
        bad.write_bytes(b"PACK not a zip")
        with self.assertRaises(IdPackError):
            idpack.pk3_entries([bad])

    def test_a_glob_matches_case_blind(self) -> None:
        entries = idpack.pk3_entries(idpack.load_order(self.folder))
        self.assertEqual([e.name for e in idpack.matching(entries, ["maps/*"])], ["MAPS/A.bsp"])


class PakTest(unittest.TestCase):
    def test_the_directory_and_the_bytes_read_back(self) -> None:
        data = pak({"maps/e1m1.bsp": b"map bytes", "progs.dat": b"progs"})
        entries = idpack.pak_entries(data)
        self.assertEqual([(e.name, e.size) for e in entries], [("maps/e1m1.bsp", 9), ("progs.dat", 5)])  # fmt: skip
        self.assertEqual(idpack.stored(data, entries[1]), b"progs")

    def test_an_entry_outside_the_file_is_refused(self) -> None:
        data = pak({"a": b"12345678"})
        with self.assertRaises(IdPackError):
            idpack.pak_entries(data[:12] + data[20:])
        with self.assertRaises(IdPackError):
            idpack.pak_entries(b"PAK!" + data[4:])


class WadTest(unittest.TestCase):
    def test_a_doom_wad_keeps_markers_and_repeated_names(self) -> None:
        data = doom_wad([("MAP01", b""), ("THINGS", b"1234"), ("MAP02", b""), ("THINGS", b"56")])
        magic, entries = idpack.wad_entries(data)
        self.assertEqual(magic, "PWAD")
        self.assertEqual([(e.index, e.name, e.size) for e in entries],
                         [(0, "MAP01", 0), (1, "THINGS", 4), (2, "MAP02", 0), (3, "THINGS", 2)])  # fmt: skip
        self.assertEqual(idpack.stored(data, entries[3]), b"56")

    def test_a_quake_and_a_half_life_wad_name_their_entry_types(self) -> None:
        magic, entries = idpack.wad_entries(quake_wad([("PALETTE", 0x40, b"p" * 8), ("WALL1", 0x44, b"m" * 6)], b"WAD2"))  # fmt: skip
        self.assertEqual((magic, [e.kind for e in entries]), ("WAD2", ["palette", "miptex"]))
        magic, entries = idpack.wad_entries(quake_wad([("{FENCE", 0x43, b"m" * 6), ("ODD", 0x99, b"")], b"WAD3"))  # fmt: skip
        self.assertEqual((magic, [e.kind for e in entries]), ("WAD3", ["miptex", "0x99"]))
        self.assertEqual(entries[0].name, "{FENCE")

    def test_a_directory_outside_the_file_is_refused(self) -> None:
        data = doom_wad([("A", b"1")])
        with self.assertRaises(IdPackError):
            idpack.wad_entries(data[:-4])
        with self.assertRaises(IdPackError):
            idpack.wad_entries(b"JUNK" + data[4:])


if __name__ == "__main__":
    unittest.main()
