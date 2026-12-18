"""The `rea-suite unreal gfx` commands on a synthetic package built here: movie objects of two
classes with their movies in `RawData`, an import from a movie of another package, and a script
export through a stand-in for FFDec. No game data. Opt-in: REA_FFDEC_INTEGRATION=1 runs the
installed FFDec on a synthetic movie."""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import struct
import sys
import tempfile
import unittest
from pathlib import Path

from rea_suite import test_swf, ue3gfx, unreal
from rea_suite.test_swf import box
from rea_suite.test_unrealpkg import Builder, compressed
from rea_suite.test_unrealprops import Tags


def importing_menu() -> bytes:
    """A menu whose button comes from `components.swf`, with a script on its one frame."""
    imports = test_swf.text("components.swf") + b"\x01\0" + struct.pack("<HH", 1, 9) + test_swf.text("MenuButton")  # fmt: skip
    tags = test_swf.tag(71, imports) + test_swf.place(1, 9, test_swf.matrix(40, 60), "btnPlay")
    return test_swf.movie(tags + test_swf.tag(12, test_swf.STOP) + test_swf.SHOW)


def package() -> bytes:
    """Movies as a game cooks them: a SwfMovie and a GFxMovieInfo with `RawData`, the second
    one referencing a movie of another package; a class default object without a movie; and an
    object of another class with a movie's name."""
    b = Builder()
    t = Tags(b)
    classes = {name: b.add_import("Core", "Class", -4, name) for name in ("SwfMovie", "GFxMovieInfo", "Texture2D")}  # fmt: skip
    b.add_import("Core", "Package", 0, "GFxUI")
    outside = b.add_import("GFxUI", "GFxMovieInfo", 0, "Components")

    def movie_object(data: bytes, extra: bytes = b"") -> bytes:
        return b.pack("i", 0) + t.int("PackTextureSize", 1024) + t.array("RawData", len(data), data) + extra + t.end()  # fmt: skip

    b.export(classes["SwfMovie"], 0, "Components", movie_object(test_swf.movie(test_swf.widget_tags() + test_swf.SHOW)))  # fmt: skip
    references = t.array("References", 1, b.pack("i", outside))
    b.export(classes["GFxMovieInfo"], 0, "main_menu", movie_object(importing_menu(), references))
    b.export(classes["SwfMovie"], 0, "Default__SwfMovie", b.pack("i", 0) + t.end())
    b.export(classes["Texture2D"], 0, "Components", b.pack("i", 0) + t.end())
    return b.plain()


FAKE_FFDEC = """\
import sys
from pathlib import Path
args = sys.argv[1:]
out, movie = Path(args[-2]), Path(args[-1])
suffix = ".pcode" if "script:pcode" in args else ".as"
target = out / "scripts" / "frame_1" / ("DoAction" + suffix)
target.parent.mkdir(parents=True)
target.write_text(" ".join(args[:-2]) + "|" + movie.name + "|" + movie.read_bytes()[:3].decode())
"""


class Case(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        (self.dir / "Menu.xxx").write_bytes(compressed(package(), "zlib"))

    def run_command(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = unreal.main(["--caller-cwd", str(self.dir), "gfx", *args])
        return code, out.getvalue(), err.getvalue()

    def extracted(self) -> None:
        self.assertEqual(self.run_command("extract", "Menu.xxx", "-o", "movies")[0], 0)


class Commands(Case):
    def test_list_names_the_movies_and_what_they_need(self) -> None:
        code, out, _ = self.run_command("list", "Menu.xxx", "--json")
        rows = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual([(r["export"], r["class"], r["name"]) for r in rows],
                         [(0, "SwfMovie", "Components"), (1, "GFxMovieInfo", "main_menu")])  # fmt: skip
        menu = rows[1]
        self.assertEqual((menu["signature"], menu["version"], menu["stage"]), ("GFX", 8, {"width": 1280, "height": 720}))  # fmt: skip
        self.assertEqual(menu["imports"], ["components.swf"])
        self.assertEqual(menu["references"], [{"path": "Components", "here": False, "class": "GFxMovieInfo"}])  # fmt: skip
        text = self.run_command("list", "Menu.xxx")[1]
        self.assertIn("needs the movie Components (in another package)", text)
        self.assertNotIn("Default__SwfMovie", text)

    def test_list_takes_the_games_own_movie_class(self) -> None:
        self.assertEqual(self.run_command("list", "Menu.xxx", "--class", "Texture2D")[1], "no movies in this package\n")  # fmt: skip
        rows = json.loads(self.run_command("list", "Menu.xxx", "--class", "gfxmovieinfo", "--json")[1])  # fmt: skip
        self.assertEqual([r["name"] for r in rows], ["main_menu"])

    def test_extract_writes_each_movie_twice_with_the_signature_swapped(self) -> None:
        code, out, _ = self.run_command("extract", "Menu.xxx", "-o", "movies")
        self.assertEqual(code, 0)
        self.assertIn("2 movies in movies", out)
        folder = self.dir / "movies"
        self.assertEqual(sorted(p.name for p in folder.iterdir()),
                         ["Components.gfx", "Components.swf", "main_menu.gfx", "main_menu.swf"])  # fmt: skip
        gfx, flash = (
            (folder / "main_menu.gfx").read_bytes(),
            (folder / "main_menu.swf").read_bytes(),
        )
        self.assertEqual(gfx, importing_menu())
        self.assertEqual((flash[:3], flash[3:]), (b"FWS", gfx[3:]))

    def test_extract_one_movie_by_a_name_other_objects_have_too(self) -> None:
        code, out, _ = self.run_command("extract", "Menu.xxx", "Components", "-o", "one")
        self.assertEqual((code, sorted(p.name for p in (self.dir / "one").iterdir())),
                         (0, ["Components.gfx", "Components.swf"]))  # fmt: skip
        self.assertIn("export 0 Components", out)
        code, _, err = self.run_command("extract", "Menu.xxx", "3", "-o", "one")
        self.assertEqual(code, 2)
        self.assertIn("is no movie", err)

    def test_two_movies_of_one_name_get_their_export_numbers(self) -> None:
        rows = [{"export": 4, "name": "Menu"}, {"export": 9, "name": "menu"}, {"export": 2, "name": "a/b"}]  # fmt: skip
        self.assertEqual(ue3gfx.file_names(rows), {4: "Menu_4", 9: "menu_9", 2: "a_b"})

    def test_tree_follows_an_import_into_the_movie_beside_it(self) -> None:
        self.extracted()
        code, out, _ = self.run_command("tree", "movies/main_menu.gfx", "--json")
        node = json.loads(out)["root"]["children"][0]
        self.assertEqual((code, node["name"], node["kind"], node["bounds"]), (0, "btnPlay", "sprite", box(40, 60, 100, 20)))  # fmt: skip
        text = self.run_command("tree", "movies/main_menu.gfx")[1]
        self.assertIn("GFX version 8", text)
        self.assertIn("imports from components.swf (MenuButton): read from", text)
        self.assertIn('  depth 1  sprite 9  "btnPlay"  import MenuButton from components.swf  box 40,60 100x20', text)  # fmt: skip
        self.assertIn('    depth 2  edit_text 2  "textField"  box 50,62 80x16  variable caption  text \'Play\'', text)  # fmt: skip
        self.assertIn("labels up@1, over@2  script on frame 2", text)

    def test_tree_without_the_imported_movie_says_so_and_gives_the_place(self) -> None:
        self.extracted()
        for name in ("Components.gfx", "Components.swf"):
            (self.dir / "movies" / name).unlink()
        text = self.run_command("tree", "movies/main_menu.swf")[1]
        self.assertIn("not found beside the movie", text)
        self.assertIn('"btnPlay"  import MenuButton from components.swf  at 40,60', text)
        (self.dir / "lib.gfx").write_bytes(test_swf.movie(test_swf.widget_tags() + test_swf.SHOW))
        self.assertIn("not found", self.run_command("tree", "movies/main_menu.swf", "--library", "lib.gfx")[1])  # fmt: skip
        (self.dir / "lib.gfx").rename(self.dir / "COMPONENTS.gfx")
        self.assertIn("box 40,60 100x20", self.run_command("tree", "movies/main_menu.swf", "--library", "COMPONENTS.gfx")[1])  # fmt: skip

    def test_tree_depth_stops_and_counts_what_is_inside(self) -> None:
        self.extracted()
        text = self.run_command("tree", "movies/main_menu.gfx", "--depth", "1")[1]
        self.assertIn("... 2 clips inside (--depth shows more)", text)
        self.assertNotIn("textField", text)

    def test_errors_are_one_line_and_exit_2(self) -> None:
        (self.dir / "junk.gfx").write_bytes(b"junk")
        for args in (("tree", "junk.gfx"), ("tree", "missing.gfx"), ("list", "junk.gfx"),
                     ("script", "junk.gfx", "-o", "out")):  # fmt: skip
            with self.subTest(args=args):
                code, out, err = self.run_command(*args)
                self.assertEqual((code, out, err.count("\n")), (2, "", 1))
                self.assertTrue(err.startswith("unreal: "))


@unittest.skipUnless(os.name == "posix", "the stand-in for FFDec is a shell script")
class Scripts(Case):
    """`gfx script` with a stand-in for FFDec that records how it was called."""

    def setUp(self) -> None:
        super().setUp()
        (self.dir / "fake.py").write_text(FAKE_FFDEC)
        launcher = self.dir / "ffdec-cli"
        launcher.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{self.dir / "fake.py"}" "$@"\n')
        launcher.chmod(launcher.stat().st_mode | stat.S_IXUSR)
        self.set_command(str(launcher))
        self.extracted()

    def set_command(self, value: str) -> None:
        old = os.environ.get("REA_FFDEC_COMMAND")
        os.environ["REA_FFDEC_COMMAND"] = value
        self.addCleanup(lambda: os.environ.pop("REA_FFDEC_COMMAND") if old is None else os.environ.update(REA_FFDEC_COMMAND=old))  # fmt: skip

    def test_script_gives_ffdec_a_copy_with_flashs_signature(self) -> None:
        code, out, _ = self.run_command("script", "movies/main_menu.gfx", "-o", "as")
        self.assertEqual((code, out), (0, "1 script files in as\n"))
        written = (self.dir / "as" / "scripts" / "frame_1" / "DoAction.as").read_text()
        self.assertEqual(written, "-export script|main_menu.swf|FWS")
        self.assertEqual([p.name for p in (self.dir / "as").iterdir()], ["scripts"])  # no copy left

    def test_pcode_asks_ffdec_for_the_bytecode(self) -> None:
        self.assertEqual(self.run_command("script", "movies/main_menu.gfx", "-o", "p", "--pcode")[0], 0)  # fmt: skip
        written = (self.dir / "p" / "scripts" / "frame_1" / "DoAction.pcode").read_text()
        self.assertTrue(written.startswith("-format script:pcode -export script|"))

    def test_a_missing_ffdec_is_an_error_that_names_the_install(self) -> None:
        self.set_command(str(self.dir / "nowhere"))
        code, _, err = self.run_command("script", "movies/main_menu.gfx", "-o", "as")
        self.assertEqual(code, 2)
        self.assertIn("FFDec does not start", err)


@unittest.skipUnless(os.environ.get("REA_FFDEC_INTEGRATION") and ue3gfx.ffdec_command(), "set REA_FFDEC_INTEGRATION=1 with FFDec installed (rea-suite tools install ffdec)")  # fmt: skip
class RealFfdec(unittest.TestCase):
    def test_ffdec_decompiles_a_frame_script(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            movie = Path(tmp, "menu.gfx")
            movie.write_bytes(importing_menu())
            files = ue3gfx.export_scripts(movie, Path(tmp, "as"))
            self.assertEqual([p.name for p in files], ["DoAction.as"])
            self.assertIn("stop();", files[0].read_text())
            pcode = ue3gfx.export_scripts(movie, Path(tmp, "p"), pcode=True)
            self.assertIn("Stop", pcode[0].read_text())


if __name__ == "__main__":
    unittest.main()
