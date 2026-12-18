"""`rea-suite unpack`: every kind told from a sample made here (unpack_samples.py), the listing
each tool's output becomes, the rules of `extract` (a new folder, --deep, --max-size, names
from the target made printable) and the routes to REA and Binary Refinery, which are not run.
A tool-backed kind is run with its tool where that is installed: 7-Zip on a zip, cabextract on
a stored cabinet (and through a WiX Burn bundle), unsquashfs on an image mksquashfs makes."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from rea_suite import (
    archive,
    refinery_run,
    unpack,
    unpack_base,
    unpack_own,
    unpack_rea,
    unpack_tools,
    unpackers,
    xdvdfs,
)
from rea_suite import unpack_samples as samples
from rea_suite.test_containers import make_zar
from rea_suite.test_disc import make_chd_header, make_ciso

ROOT = Path(__file__).resolve().parents[2]
MSI_CLSID = bytes.fromhex("84100c0000000000c000000000000046")
NSIS_HEADER = struct.pack("<I", 0) + b"\xef\xbe\xad\xdeNullsoftInst" + bytes(8)
INNO_SETUP_DATA = b"Inno Setup Setup Data (6.4.0) (u)".ljust(64, b"\0")
SEVEN_ZIP_LIST = """Path = app/readme.txt
Size = 12
Packed Size = 10
Attributes = A

Path = app
Size = 0
Attributes = D

Path = app/\x1b[2Jevil.bin
Size = 7
Folder = -
"""
CABEXTRACT_LIST = """Viewing cabinet: a.cab
 File size | Date       Time     | Name
-----------+---------------------+-------------
        10 | 01.01.2025 00:00:00 | hello.txt
      2048 | 01.01.2025 00:00:00 | dir\\a | b.dll

All done, no errors.
"""
UNSHIELD_LIST = """Cabinet: data1.cab
        1024  Program\\app.exe
          12  readme.txt
 --------  -------
          2 files
"""


def inno() -> bytes:
    """An executable with Inno Setup's loader table: it names where the setup data starts."""
    image = samples.pe(resources=[(10, 11111, b"rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a" + bytes(12))])
    where = image.index(b"rDlPtS") + 16
    return image[:where] + struct.pack("<I", len(image)) + image[where + 4 :] + INNO_SETUP_DATA


SAMPLES = {
    "msi": lambda: samples.ole(MSI_CLSID),
    "cab": lambda: samples.cab("a.txt", b"a"),
    "installshield-cab": lambda: b"ISc(" + bytes(60),
    "dmg": lambda: bytes(1000) + b"koly" + bytes(508),
    "rpm": lambda: b"\xed\xab\xee\xdb\x03\x00" + bytes(90),
    "snap": lambda: b"hsqs" + bytes(92),
    "appimage": lambda: samples.elf(b"AI\x02", b"hsqs" + bytes(92)),
    "appimage1": lambda: samples.elf(b"AI\x01", bytes(96)),
    "macos-pkg": lambda: b"xar!" + bytes(60),
    "deb": lambda: b"!<arch>\ndebian-binary   1700000000  0     0     100644  4         `\n2.0\n",
    "asar": lambda: struct.pack("<IIII", 4, 40, 36, 30) + b'{"files":{"main.js":{}}}',
    "msix": lambda: samples.zip_of({"AppxManifest.xml": b"<Package/>", "App.exe": b"MZ"}),
    "wix-burn": lambda: samples.pe(
        [(".wixburn", samples.burn_section(0x600, [4]))], overlay=b"MSCF"
    ),
    "squirrel": lambda: samples.pe(
        resources=[("DATA", 131, samples.zip_of({"Update.exe": b"MZ"}))]
    ),
    "nsis": lambda: samples.pe(overlay=NSIS_HEADER),
    "inno": inno,
    "autoit": lambda: samples.pe(resources=[(10, "SCRIPT", b"\xa3\x48\x4b\xbe")]),
    "nuitka": lambda: samples.pe(resources=[(10, 27, b"KAY" + bytes(20))]),
    "pyinstaller": lambda: samples.elf(after=bytes(40) + b"MEI\x0c\x0b\x0a\x0b\x0e" + bytes(80)),
    "dotnet-bundle": lambda: samples.pe(
        [(".data", struct.pack("<Q", 0x1234) + hashlib.sha256(b".net core bundle").digest())]
    ),
    "node-sea": lambda: samples.pe(resources=[(10, "NODE_SEA_BLOB", b"blob")]),
    "bun": lambda: samples.elf(after=b"module graph\n---- Bun! ----\n"),
    "deno": lambda: samples.elf(after=b"payload" + b"d3n0l4nd" + bytes(32)),
    "installshield-exe": lambda: samples.pe(overlay=b"ISSetupStream\0" + bytes(40)),
    "sfx": lambda: samples.pe(overlay=b"7z\xbc\xaf\x27\x1c" + bytes(40)),
    "archive": lambda: samples.zip_of({"a.txt": b"a"}),
    "pbzx": lambda: samples.pbzx_stream([(b"070701", True)]),
    "zar": lambda: make_zar({"a.txt": b"a"}),
    "chd": make_chd_header,
    "cso": lambda: make_ciso(bytes(4096)),
    "xdvdfs": lambda: bytes(32 * 2048) + (xdvdfs.MAGIC + bytes(0x7EC - 20) + xdvdfs.MAGIC),
}


class Folder(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def file(self, name: str, data: bytes) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def kind(self, data: bytes) -> str | None:
        # The name says nothing: detection reads the bytes.
        found = unpack.find(self.file("sample.bin", data))
        return found[1].kind if found else None

    def cli(self, *arguments: str, code: int = 0) -> tuple[str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            result = unpack.main(["--caller-cwd", str(self.root), *arguments])
        self.assertEqual(result, code, err.getvalue())
        return out.getvalue(), err.getvalue()


class Detection(Folder):
    def test_every_kind_is_told_from_its_bytes(self) -> None:
        with patch.object(unpack_tools, "innoextract_newest", return_value=None):
            for kind, sample in SAMPLES.items():
                with self.subTest(kind=kind):
                    self.assertEqual(self.kind(sample()), kind)

    def test_every_kind_has_a_sample_here(self) -> None:
        tested = set(SAMPLES) | {"clickonce", "velopack"}  # those two: classes below
        self.assertEqual({u.kind for u in unpackers.UNPACKERS}, tested)

    def test_files_of_no_kind_are_unknown(self) -> None:
        for data in (b"", b"plain text", samples.pe(), samples.elf(), samples.pe(overlay=b"notes")):
            self.assertIsNone(self.kind(data))

    def test_a_compound_file_that_is_no_msi_goes_to_7zip(self) -> None:
        found = unpack.find(self.file("doc.bin", samples.ole(bytes(16))))
        self.assertEqual((found[1].kind, found[1].title), ("archive", "OLE compound file"))

    def test_a_zip_with_a_nuspec_is_a_nuget_package(self) -> None:
        found = unpack.find(self.file("p.bin", samples.zip_of({"App.nuspec": b"<package/>"})))
        self.assertEqual((found[1].kind, found[1].title), ("archive", "NuGet package (a zip)"))

    def test_velopacks_setup_is_not_just_a_self_extractor(self) -> None:
        package = samples.zip_of({"App.nuspec": b"<package/>"})
        offset = len(samples.pe([(".data", bytes(48))]))
        record = struct.pack("<qq", offset, len(package)) + hashlib.sha256(b"squirrel bundle").digest()  # fmt: skip
        self.assertEqual(self.kind(samples.pe([(".data", record)], overlay=package)), "velopack")
        self.assertEqual(self.kind(samples.pe([(".data", bytes(48))], overlay=package)), "sfx")

    def test_a_dotnet_host_without_a_bundle_is_no_bundle(self) -> None:
        empty = bytes(8) + hashlib.sha256(b".net core bundle").digest()
        self.assertIsNone(self.kind(samples.pe([(".data", empty)])))

    def test_an_appimage_whose_image_is_not_squashfs_says_so(self) -> None:
        _, match, _ = unpack.find(self.file("a.bin", samples.elf(b"AI\x02", b"DWARFS" + bytes(90))))
        self.assertEqual(match.kind, "appimage")
        self.assertIn("not squashfs", match.notes[0])

    def test_inno_newer_than_innoextract_reads_goes_to_binary_refinery(self) -> None:
        path = self.file("setup.bin", inno())
        for newest, owner in (((6, 0, 5), "Binary Refinery"), ((6, 5, 0), "innoextract"), (None, "innoextract")):  # fmt: skip
            with patch.object(unpack_tools, "innoextract_newest", return_value=newest):
                _, match, _ = unpack.find(path)
            self.assertEqual((match.owner, match.details["version"]), (owner, "6.4.0"))

    def test_innoextracts_own_words_give_its_newest_version(self) -> None:
        words = "innoextract 1.9\nExtracts installers created by Inno Setup 1.2.10 to 6.0.5\n"
        with patch.object(unpack_tools, "tool", return_value="innoextract"), patch.object(unpack_tools, "capture", return_value=words):  # fmt: skip
            self.assertEqual(unpack_tools.innoextract_newest(), (6, 0, 5))


class Listings(unittest.TestCase):
    def test_7zips_technical_listing_gives_files_with_sizes(self) -> None:
        entries = unpack_tools.SevenZip().parse(SEVEN_ZIP_LIST)
        self.assertEqual([(e.path, e.size) for e in entries], [("app/readme.txt", 12), ("app/\x1b[2Jevil.bin", 7)])  # fmt: skip

    def test_cabextracts_table_gives_files_with_sizes(self) -> None:
        entries = unpack_tools.Cab().parse(CABEXTRACT_LIST)
        self.assertEqual([(e.path, e.size) for e in entries], [("hello.txt", 10), ("dir\\a | b.dll", 2048)])  # fmt: skip

    def test_unshields_rows_give_files_and_not_the_totals(self) -> None:
        entries = unpack_tools.InstallShieldCab().parse(UNSHIELD_LIST)
        self.assertEqual([(e.path, e.size) for e in entries], [("Program\\app.exe", 1024), ("readme.txt", 12)])  # fmt: skip

    def test_a_listing_prints_target_names_as_text(self) -> None:
        row = {"file": "a.zip", "kind": "archive", "owner": "7-Zip", "command": None, "text": "", "entries": [{"path": "a\x1b[2J\u202eb", "size": 1}]}  # fmt: skip
        text = "\n".join(unpack.listing_lines(row))
        self.assertIn("a\\x1b[2J\\u202eb", text)
        self.assertNotIn("\x1b", text)


class Extraction(Folder):
    def squirrel(self, files: dict[str, bytes]) -> Path:
        return self.file("Setup.exe", samples.pe(resources=[("DATA", 131, samples.zip_of(files))]))

    def test_squirrels_package_is_written_out(self) -> None:
        self.squirrel({"Update.exe": b"MZ", "RELEASES": b"abc", "App-1.0.0-full.nupkg": b"pkg"})
        out, _ = self.cli("list", "Setup.exe")
        self.assertIn("3\tApp-1.0.0-full.nupkg", out)
        out, _ = self.cli("extract", "Setup.exe", "--json")
        row = json.loads(out)
        target = self.root / "Setup.exe.unpacked"
        self.assertEqual((row["kind"], row["files"], row["out"]), ("squirrel", 3, str(target)))
        self.assertEqual((target / "App-1.0.0-full.nupkg").read_bytes(), b"pkg")

    def test_velopacks_package_is_written_out(self) -> None:
        package = samples.zip_of({"App.nuspec": b"<package/>", "lib/app/App.exe": b"MZ"})
        offset = len(samples.pe([(".data", bytes(48))]))
        record = struct.pack("<qq", offset, len(package)) + hashlib.sha256(b"squirrel bundle").digest()  # fmt: skip
        self.file("Setup.exe", samples.pe([(".data", record)], overlay=package))
        self.cli("extract", "Setup.exe", "-o", "out", "--deep", "1")
        self.assertEqual((self.root / "out" / "package.nupkg").read_bytes(), package)

    def test_a_folder_with_files_in_it_is_refused(self) -> None:
        self.squirrel({"a": b"1"})
        self.file("out/mine.txt", b"keep")
        _, err = self.cli("extract", "Setup.exe", "-o", "out", code=1)
        self.assertIn("not an empty folder", err)
        self.assertEqual([p.name for p in (self.root / "out").iterdir()], ["mine.txt"])

    def test_a_name_that_leaves_the_folder_is_refused(self) -> None:
        self.squirrel({"../escaped.txt": b"no"})
        _, err = self.cli("extract", "Setup.exe", "-o", "out", code=1)
        self.assertIn("unsafe path", err)
        self.assertFalse((self.root / "escaped.txt").exists())

    def test_more_than_max_size_stops_the_run(self) -> None:
        self.squirrel({"big.bin": bytes(200_000)})
        _, err = self.cli("extract", "Setup.exe", "-o", "out", "--max-size", "100K", code=1)
        self.assertIn("more than --max-size allows", err)

    def test_deep_opens_what_is_inside_and_no_further(self) -> None:
        inner = samples.pbzx_stream([(b"070701 inner archive", True)])
        self.squirrel({"Payload": inner, "notes.txt": b"text"})
        for deep, there in (("1", False), ("2", True)):
            out, _ = self.cli("extract", "Setup.exe", "-o", f"out{deep}", "--deep", deep, "--json")
            row = json.loads(out)
            nested = self.root / f"out{deep}" / "Payload.unpacked" / "Payload.cpio"
            self.assertEqual(nested.exists(), there)
            self.assertEqual([n["kind"] for n in row["nested"]], ["pbzx"] if there else [])
        self.assertEqual(nested.read_bytes(), b"070701 inner archive")

    def test_a_nested_file_that_does_not_unpack_is_a_note(self) -> None:
        self.squirrel({"Payload": samples.pbzx_stream([(b"x" * 50, False)])[:-9]})
        out, _ = self.cli("extract", "Setup.exe", "-o", "out", "--json")
        self.assertIn("Payload: the stream stops", json.loads(out)["notes"][-1])

    def test_the_budget_holds_across_levels(self) -> None:
        self.squirrel({"Payload": samples.pbzx_stream([(bytes(300_000), True)])})
        _, err = self.cli("extract", "Setup.exe", "-o", "out", "--max-size", "100K", code=1)
        self.assertIn("more than --max-size allows", err)

    def test_links_inside_are_not_followed(self) -> None:
        secret = self.file("secret.zip", samples.zip_of({"s": b"s"}))
        self.squirrel({"a.txt": b"a"})
        with patch.object(unpack_own.Squirrel, "extract", lambda *_: (self.root / "out").mkdir() or (self.root / "out" / "link").symlink_to(secret) or []):  # fmt: skip
            out, _ = self.cli("extract", "Setup.exe", "-o", "out", "--json")
        self.assertEqual(json.loads(out)["nested"], [])

    def test_a_kind_without_a_route_says_what_reads_it(self) -> None:
        self.file("setup.exe", samples.pe(overlay=b"ISSetupStream\0" + bytes(40)))
        _, err = self.cli("extract", "setup.exe", code=1)
        self.assertIn("ISx", err)

    def test_an_unknown_file_is_an_error_for_extract_and_an_answer_for_identify(self) -> None:
        self.file("notes.txt", b"plain")
        _, err = self.cli("extract", "notes.txt", code=1)
        self.assertIn("not a kind this command knows", err)
        out, _ = self.cli("identify", "notes.txt", "--no-die", "--json")
        self.assertIsNone(json.loads(out)["kind"])


class ClickOnceDeployments(Folder):
    def test_the_application_is_copied_without_deploy(self) -> None:
        from rea_suite.test_unpack_readers import APPLICATION, DEPLOYMENT

        app = "Application Files/Notes_1_2_0_0"
        self.file("site/Notes.application", DEPLOYMENT.encode())
        self.file(f"site/{app}/Notes.exe.manifest", APPLICATION.encode())
        self.file(f"site/{app}/Notes.exe.deploy", b"MZ123")
        self.file("outside.txt", b"out")
        out, _ = self.cli("identify", "site/Notes.application", "--no-die", "--json")
        self.assertEqual(json.loads(out)["kind"], "clickonce")
        out, _ = self.cli("extract", "site/Notes.application", "-o", "out", "--json")
        row = json.loads(out)
        self.assertEqual((self.root / "out" / app / "Notes.exe").read_bytes(), b"MZ123")
        self.assertIn(f"not on disk: {app}/gone.dll", row["notes"])
        self.assertEqual(row["files"], 2)  # the application manifest and Notes.exe


class SecondOpinion(Folder):
    def test_die_agrees_differs_or_has_no_word(self) -> None:
        nsis = ["PE32", "Installer: Nullsoft Scriptable Install System(3.08)[zlib]"]
        self.assertEqual(unpack.die_verdict("nsis", nsis), "agrees")
        self.assertEqual(unpack.die_verdict("inno", nsis), "differs")
        self.assertEqual(unpack.die_verdict(None, nsis), "names Nullsoft")
        self.assertIsNone(unpack.die_verdict("velopack", ["PE32", "Compiler: MSVC"]))
        self.assertIsNone(unpack.die_verdict("nsis", None))

    def test_identify_shows_both_and_makes_dies_words_printable(self) -> None:
        self.file("setup.exe", samples.pe(overlay=NSIS_HEADER))
        with (
            patch.object(unpack, "die_lines", return_value=["Installer: Nullsoft\\x1b[2J"]),
            patch.object(archive, "seven_zip", return_value="7z"),
        ):
            out, _ = self.cli("identify", "setup.exe")
        self.assertIn("setup.exe: NSIS installer", out)
        self.assertIn("route    7z x", out)
        self.assertRegex(out, r"die +agrees")

    def test_identify_names_the_kind_when_its_tool_is_not_installed(self) -> None:
        self.file("setup.exe", samples.pe(overlay=NSIS_HEADER))
        with patch.object(archive, "seven_zip", return_value=None):
            out, _ = self.cli("identify", "--no-die", "setup.exe")
        self.assertIn("setup.exe: NSIS installer", out)
        self.assertIn("route    7-Zip is not installed (7zip): rea-suite setup", out)

    def test_die_is_asked_as_a_separate_program_and_may_be_absent(self) -> None:
        done = subprocess.CompletedProcess([], 1, "", "diec: die-python is not installed")
        with patch.object(subprocess, "run", return_value=done) as run:
            self.assertIsNone(unpack.die_lines(self.root / "a.exe"))
        self.assertEqual(run.call_args.args[0][1:3], ["-m", "rea_suite.diec"])


class Routes(Folder):
    """What goes to REA and to Binary Refinery: the commands, with nothing run."""

    def test_reas_kinds_are_inspected_and_extracted_by_rea(self) -> None:
        path = self.file("app.asar", SAMPLES["asar"]())
        unpacker, match, probe = unpack.find(path)
        with patch.object(unpack_rea, "capture", return_value="format: asar") as capture:
            listed = unpacker.list(probe, match)
        self.assertEqual(capture.call_args.args[0][2:], ["inspect-artifact", str(path)])
        self.assertEqual((listed.text, listed.command[:2]), ("format: asar", ["rea", "inspect-artifact"]))  # fmt: skip
        out = self.root / "out"
        out.mkdir()
        with patch.object(unpack_rea, "run_into", return_value=0) as run:
            unpacker.extract(probe, match, out, 5000)
        command = run.call_args.args[0]
        self.assertEqual(command[2:6], ["extract-artifact", str(path), "--output-root", str(out)])
        self.assertIn('{"expanded_bytes": 5000}', command)
        self.assertFalse(out.exists())  # REA makes the folder itself

    def test_a_deb_is_inspected_by_rea_and_extracted_by_7zip(self) -> None:
        unpacker, match, probe = unpack.find(self.file("p.deb", SAMPLES["deb"]()))
        with patch.object(unpack_tools, "seven_zip", return_value="7z"):
            self.assertEqual(unpacker.extract_command(probe, match, self.root)[:2], ["7z", "x"])
        with patch.object(unpack_rea, "capture", return_value="format: deb"):
            self.assertEqual(unpacker.list(probe, match).command[1], "inspect-artifact")

    def test_an_appimage_is_read_at_the_offset_and_never_run(self) -> None:
        path = self.file("tool.AppImage", SAMPLES["appimage"]())
        unpacker, match, probe = unpack.find(path)
        with patch.object(unpack_tools, "tool", return_value="unsquashfs"):
            command = unpacker.extract_command(probe, match, self.root / "out")
        self.assertEqual(command[0], "unsquashfs")
        self.assertEqual(command[-3:], ["-o", str(len(samples.elf())), str(path)])

    def test_refinerys_items_go_through_our_own_path_check(self) -> None:
        class Chunk(bytes):
            meta: dict

        def chunk(path: str, data: bytes) -> Chunk:
            made = Chunk(data)
            made.meta = {"path": path}
            return made

        class Unit:
            def __init__(self, *patterns: str, list: bool = False) -> None:
                pass

            def __ror__(self, data: bytes) -> list[Chunk]:
                return [chunk("app\\main.au3", b"script"), chunk("../../evil", b"x"), chunk("C:\\abs", b"y")]  # fmt: skip

        out, err = self.root / "out", io.StringIO()
        with patch.object(refinery_run, "unit", return_value=Unit), contextlib.redirect_stderr(err):
            self.assertEqual(refinery_run.extract("a3x", b"", out, 100, []), 1)
            self.assertEqual((out / "app" / "main.au3").read_bytes(), b"script")
            self.assertEqual(err.getvalue().count("skipped"), 2)
            with self.assertRaises(SystemExit):
                refinery_run.extract("a3x", b"", self.root / "small", 3, [])
        self.assertFalse((self.root / "evil").exists())

    def test_refinery_is_one_uv_tool_with_prefixed_commands_on_every_platform(self) -> None:
        """Its 400 commands (zstd, rev, md5, ...) would hide the system's: both environments
        give them the same prefix at install time."""
        self.assertIn("\nbinary-refinery\n", (ROOT / "common/uv-tools.txt").read_text())
        self.assertIn('export REFINERY_PREFIX="r."', (ROOT / "common/env.sh").read_text())
        self.assertIn("$env:REFINERY_PREFIX = 'r.'", (ROOT / "platforms/windows/env.ps1").read_text())  # fmt: skip

    def test_the_document_names_every_kind(self) -> None:
        text = (ROOT / "docs/APPLICATIONS.md").read_text()
        for unpacker in unpackers.UNPACKERS:
            self.assertIn(f"`{unpacker.kind}`", text)


class Limits(Folder):
    def test_sizes_are_plain_or_with_a_unit(self) -> None:
        self.assertEqual([unpack.size(t) for t in ("12345", "500M", "8g")], [12345, 500 << 20, 8 << 30])  # fmt: skip
        for bad in ("", "0", "-1", "G", "1.5G"):
            with self.assertRaises(argparse.ArgumentTypeError):
                unpack.size(bad)

    @unittest.skipIf(sys.platform == "win32", "process groups: POSIX")
    def test_a_program_that_writes_too_much_is_stopped(self) -> None:
        writer = (
            "import time, pathlib; pathlib.Path('big').write_bytes(bytes(50000)); time.sleep(60)"
        )
        started = time.monotonic()
        with self.assertRaises(unpack_base.OverBudget):
            unpack_base.run_into([sys.executable, "-c", writer], self.root / "out", 1000)
        self.assertLess(time.monotonic() - started, 30)

    def test_a_tools_failure_is_one_printable_line(self) -> None:
        with self.assertRaisesRegex(unpack_base.UnpackError, r"failed: bad\\x1b\[2J archive"):
            unpack_base.run_into([sys.executable, "-c", "import sys; sys.exit('bad\\x1b[2J archive')"], self.root / "o", 1000)  # fmt: skip
        self.assertEqual(unpack_base.last_line('error: Analysis failed\nmessage: "no reader"\ndetails:'), 'message: "no reader"')  # fmt: skip


class WithTools(Folder):
    @unittest.skipUnless(archive.seven_zip(), "7-Zip not installed")
    def test_7zip_lists_and_extracts_a_zip(self) -> None:
        self.file("a.zip", samples.zip_of({"dir/a.txt": b"hello"}))
        out, _ = self.cli("list", "a.zip")
        self.assertIn("5\tdir/a.txt", out)
        self.cli("extract", "a.zip", "-o", "out")
        self.assertEqual((self.root / "out/dir/a.txt").read_bytes(), b"hello")

    @unittest.skipUnless(archive.seven_zip(), "7-Zip not installed")
    def test_7zip_opens_the_zip_after_an_executable(self) -> None:
        self.file("sfx.exe", samples.pe(overlay=samples.zip_of({"inside.txt": b"in"})))
        self.cli("extract", "sfx.exe", "-o", "out")
        self.assertEqual((self.root / "out/inside.txt").read_bytes(), b"in")

    @unittest.skipUnless(shutil.which("cabextract"), "cabextract not installed")
    def test_cabextract_lists_and_extracts_a_cabinet(self) -> None:
        self.file("a.cab", samples.cab("hello.txt", b"hello cab\n"))
        out, _ = self.cli("list", "a.cab")
        self.assertIn("10\thello.txt", out)
        self.cli("extract", "a.cab", "-o", "out")
        self.assertEqual((self.root / "out/hello.txt").read_bytes(), b"hello cab\n")

    @unittest.skipUnless(shutil.which("cabextract"), "cabextract not installed")
    def test_a_burn_bundles_containers_are_opened_one_level_down(self) -> None:
        ux, attached = samples.cab("manifest.xml", b"<m/>"), samples.cab("app.msi", b"msi!")
        stub = len(samples.pe([(".wixburn", bytes(64))]))
        section = samples.burn_section(stub, [len(ux), len(attached)])
        self.file("bundle.exe", samples.pe([(".wixburn", section)], overlay=ux + attached))
        out, _ = self.cli("extract", "bundle.exe", "-o", "out", "--json")
        self.assertEqual([n["kind"] for n in json.loads(out)["nested"]], ["cab", "cab"])
        self.assertEqual((self.root / "out/attached-1.cab.unpacked/app.msi").read_bytes(), b"msi!")

    @unittest.skipUnless(shutil.which("unsquashfs") and shutil.which("mksquashfs"), "squashfs-tools not installed")  # fmt: skip
    def test_unsquashfs_reads_an_appimage_at_its_offset(self) -> None:
        self.file("tree/AppRun", b"#!/bin/sh\n")
        self.file("tree/usr/share/app.txt", b"data")
        image = self.root / "image.sqfs"
        subprocess.run(["mksquashfs", str(self.root / "tree"), str(image), "-quiet", "-no-progress"], check=True, capture_output=True)  # fmt: skip
        self.file("tool.AppImage", samples.elf(b"AI\x02", image.read_bytes()))
        out, _ = self.cli("list", "tool.AppImage")
        self.assertIn("\tusr/share/app.txt", out)
        self.cli("extract", "tool.AppImage", "-o", "out", "--deep", "1")
        self.assertEqual((self.root / "out/usr/share/app.txt").read_bytes(), b"data")


if __name__ == "__main__":
    unittest.main()
