"""Game discs through `rea-suite unpack`: a ZArchive read by the suite itself (one file by --glob,
or all), an Xbox disc image routed to extract-xiso, a CHD routed to chdman, a CSO written back
as its ISO. The samples are made here (test_containers.py, test_disc.py), no game bytes.

extract-xiso and chdman are separate programs: where one is installed it is run on a sample,
elsewhere (CI's image) those tests are skipped and the command line and the listing's reading
are checked instead.

Opt-in, read-only: REA_ZAR_SAMPLE=<a .zar> lists a real archive through `unpack`.
"""

from __future__ import annotations

import os
import shutil
import unittest
from pathlib import Path
from unittest.mock import patch

from rea_suite import unpack, unpack_discs, xdvdfs
from rea_suite.test_containers import make_xdvdfs, make_zar
from rea_suite.test_disc import ISO, make_chd_header, make_ciso
from rea_suite.test_unpack import Folder

GAME = {
    "default.xex": b"XEX2" + bytes(60),
    "Media/intro.wmv": os.urandom(70_000),
    "Media/Maps/level 1.map": b"map" * 400,
    "update/default.xex": b"another",
}
XISO_LIST = """extract-xiso v2.7.1 (01.11.14) for linux - written by in <in@fishtank.com>

listing game.iso:

/default.xex (100 bytes)
/Media/ (0 bytes)
/Media/a (b).bin (5000 bytes)
/Media/\x1b[2Jevil (7 bytes)
/zero.dat (0 bytes)

4 files in game.iso total 5107 bytes
"""


class ZarKind(Folder):
    def test_it_is_told_by_its_footer_and_listed_with_what_a_360_game_holds(self) -> None:
        self.file("game.bin", make_zar(GAME))
        out, _ = self.cli("identify", "--no-die", "game.bin")
        self.assertIn("kind     zar", out)
        self.assertIn("route    rea-suite's own reader (zar.py)", out)
        out, _ = self.cli("list", "game.bin")
        self.assertIn("default.xex is its program", out)
        self.assertIn("rea-suite xbox360 info", out)
        self.assertIn("70000\tMedia/intro.wmv", out)

    def test_an_archive_without_default_xex_gets_no_such_note(self) -> None:
        self.file("data.zar", make_zar({"content/a.bin": b"a"}))
        out, _ = self.cli("list", "data.zar")
        self.assertNotIn("default.xex", out)

    def test_everything_is_extracted_byte_for_byte(self) -> None:
        self.file("game.zar", make_zar(GAME))
        self.cli("extract", "game.zar", "-o", "out", "--deep", "1")
        for path, data in GAME.items():
            self.assertEqual((self.root / "out" / path).read_bytes(), data)

    def test_a_glob_takes_one_file_and_leaves_the_rest(self) -> None:
        self.file("game.zar", make_zar(GAME))
        out, _ = self.cli("extract", "game.zar", "-o", "out", "--glob", "DEFAULT.xex")
        self.assertIn("1 file(s)", out)
        self.assertEqual((self.root / "out" / "default.xex").read_bytes(), GAME["default.xex"])
        self.assertEqual([p.name for p in (self.root / "out").iterdir()], ["default.xex"])

    def test_a_star_crosses_folders_and_globs_add_up(self) -> None:
        self.file("game.zar", make_zar(GAME))
        self.cli("extract", "game.zar", "-o", "out", "--glob", "*.xex", "--glob", "media/maps/*")
        found = sorted(p.relative_to(self.root / "out").as_posix() for p in (self.root / "out").rglob("*") if p.is_file())  # fmt: skip
        self.assertEqual(found, ["Media/Maps/level 1.map", "default.xex", "update/default.xex"])

    def test_a_glob_that_matches_nothing_is_said(self) -> None:
        self.file("game.zar", make_zar(GAME))
        _, err = self.cli("extract", "game.zar", "-o", "out", "--glob", "*.exe", code=1)
        self.assertIn("nothing in the archive matches *.exe", err)

    def test_a_glob_on_a_kind_that_is_extracted_whole_is_refused(self) -> None:
        self.file("game.cso", make_ciso(ISO))
        _, err = self.cli("extract", "game.cso", "-o", "out", "--glob", "*.elf", code=1)
        self.assertIn("--glob is for a kind the suite reads itself", err)

    def test_more_than_max_size_stops_before_anything_is_written(self) -> None:
        self.file("game.zar", make_zar(GAME))
        _, err = self.cli("extract", "game.zar", "-o", "out", "--max-size", "1K", code=1)
        self.assertIn("more than --max-size allows", err)
        self.assertFalse(any((self.root / "out").rglob("*")) if (self.root / "out").exists() else False)  # fmt: skip
        self.cli("extract", "game.zar", "-o", "one", "--max-size", "1K", "--glob", "default.xex")

    def test_a_damaged_archive_is_refused_in_one_line(self) -> None:
        data = bytearray(make_zar(GAME))
        data[-100:-60] = bytes(40)  # the footer's total size and sections
        self.file("game.zar", bytes(data))
        _, err = self.cli("list", "game.zar", code=1)
        self.assertEqual(err.count("\n"), 1)

    @unittest.skipUnless("REA_ZAR_SAMPLE" in os.environ, "set REA_ZAR_SAMPLE")
    def test_a_real_archive_lists_through_unpack(self) -> None:
        row = unpack.listing(Path(os.environ["REA_ZAR_SAMPLE"]))
        self.assertEqual(row["kind"], "zar")
        self.assertTrue(row["entries"])


class XboxDiscKind(Folder):
    def disc(self, layout: str = "XISO") -> Path:
        files = {"default.xex": b"x" * 100, "Media/a b.bin": b"y" * 5000, "zero.dat": b""}
        path = make_xdvdfs(self.root / "game.iso", files, xdvdfs.OFFSETS[layout])
        # The pinned extract-xiso reads at every layout's offset: a real disc is that long.
        os.truncate(path, max(path.stat().st_size, xdvdfs.OFFSETS["XGD1"] + 64 * xdvdfs.SECTOR))
        return path

    def test_a_redump_image_is_an_xbox_disc_before_it_is_an_iso(self) -> None:
        path = self.disc("XGD2")
        with path.open("r+b") as f:  # the video partition 7-Zip would stop at
            f.seek(0x8001)
            f.write(b"CD001")
        with patch.object(unpack_discs, "tool", return_value="/tools/extract-xiso"):
            out, _ = self.cli("identify", "--no-die", "game.iso")
        self.assertIn("kind     xdvdfs", out)
        self.assertIn("(XGD2, at 0xfd90000)", out)
        self.assertRegex(out, r"route +extract-xiso -x -d <dir> .*game\.iso")

    def test_without_extract_xiso_the_kind_is_still_named(self) -> None:
        self.disc()
        with patch.object(shutil, "which", return_value=None):
            out, _ = self.cli("identify", "--no-die", "game.iso")
            _, err = self.cli("list", "game.iso", code=1)
        self.assertIn("kind     xdvdfs", out)
        self.assertIn(
            "extract-xiso is not installed (tools.yml extract-xiso): rea-suite setup", out
        )
        self.assertIn("extract-xiso is not installed", err)

    def test_its_listing_reads_as_files_with_sizes(self) -> None:
        entries = unpack_discs.XboxDisc().parse(XISO_LIST)
        self.assertEqual(
            [(e.path, e.size) for e in entries],
            [
                ("default.xex", 100),
                ("Media/a (b).bin", 5000),
                ("Media/\x1b[2Jevil", 7),
                ("zero.dat", 0),
            ],
        )

    def test_a_name_with_an_escape_sequence_is_printed_as_text(self) -> None:
        self.disc()
        with (
            patch.object(unpack_discs, "tool", return_value="/tools/extract-xiso"),
            patch.object(unpack_discs.ToolKind, "list", autospec=True) as listed,
        ):
            listed.return_value = unpack_discs.Listing(unpack_discs.XboxDisc().parse(XISO_LIST))
            out, _ = self.cli("list", "game.iso")
        self.assertNotIn("\x1b", out)
        self.assertIn("default.xex is its program", out)

    @unittest.skipUnless(shutil.which("extract-xiso"), "extract-xiso is not installed")
    def test_extract_xiso_itself_lists_and_extracts_every_layout(self) -> None:
        for layout in xdvdfs.OFFSETS:
            with self.subTest(layout):
                self.disc(layout)
                out, _ = self.cli("list", "game.iso")
                self.assertIn("5000\tMedia/a b.bin", out)
                target = f"out-{layout}"
                self.cli("extract", "game.iso", "-o", target, "--deep", "1")
                self.assertEqual((self.root / target / "Media" / "a b.bin").read_bytes(), b"y" * 5000)  # fmt: skip
                self.assertEqual((self.root / target / "default.xex").read_bytes(), b"x" * 100)


class PackedImages(Folder):
    def test_a_cso_unpacks_to_its_iso(self) -> None:
        self.file("game.cso", make_ciso(ISO))
        out, _ = self.cli("list", "game.cso")
        self.assertIn(f"{len(ISO)}\tgame.iso", out)
        self.cli("extract", "game.cso", "-o", "out", "--deep", "1")
        self.assertEqual((self.root / "out" / "game.iso").read_bytes(), ISO)

    def test_a_cso_larger_than_max_size_writes_nothing(self) -> None:
        self.file("game.cso", make_ciso(ISO))
        _, err = self.cli("extract", "game.cso", "-o", "out", "--max-size", "1K", code=1)
        self.assertIn("more than --max-size allows", err)
        self.assertFalse((self.root / "out" / "game.iso").exists())

    def test_a_chd_is_named_with_what_it_holds_and_routed_to_chdman(self) -> None:
        self.file("game.chd", make_chd_header(logical=4096))
        with patch.object(unpack_discs, "tool", return_value="/usr/bin/chdman"):
            out, _ = self.cli("identify", "--no-die", "game.chd")
            listed, _ = self.cli("list", "game.chd")
        self.assertIn("game.chd: CHD disc image (DVD)", out)
        self.assertRegex(out, r"route +chdman extractdvd -i .*game\.chd -o <dir>/game\.iso")
        self.assertIn("4096\tgame.iso", listed)

    def test_without_chdman_a_chd_is_still_named_and_listed(self) -> None:
        self.file("game.chd", make_chd_header())
        with patch.object(shutil, "which", return_value=None):
            out, _ = self.cli("identify", "--no-die", "game.chd")
            listed, _ = self.cli("list", "game.chd")
            _, err = self.cli("extract", "game.chd", "-o", "out", code=1)
        self.assertIn("chdman is not installed (mame-tools): rea-suite setup", out)
        self.assertIn("game.iso", listed)
        self.assertIn("chdman is not installed", err)

    def test_a_chd_larger_than_max_size_is_stopped_before_chdman_runs(self) -> None:
        self.file("game.chd", make_chd_header(logical=1 << 40))
        with (
            patch.object(unpack_discs, "tool", return_value="/usr/bin/chdman"),
            patch.object(unpack_discs, "run_into") as run,
        ):
            _, err = self.cli("extract", "game.chd", "-o", "out", code=1)
        self.assertIn("more than --max-size allows", err)
        run.assert_not_called()

    @unittest.skipUnless(shutil.which("chdman"), "chdman is not installed")
    def test_chdman_itself_unpacks_a_chd_made_here(self) -> None:
        import subprocess

        iso = self.file("made.iso", os.urandom(2048) * 4 + bytes(2048 * 28))
        subprocess.run(["chdman", "createdvd", "-i", str(iso), "-o", str(self.root / "made.chd")], capture_output=True, check=True)  # fmt: skip
        self.cli("extract", "made.chd", "-o", "out", "--deep", "1")
        self.assertEqual((self.root / "out" / "made.iso").read_bytes(), iso.read_bytes())


if __name__ == "__main__":
    unittest.main()
