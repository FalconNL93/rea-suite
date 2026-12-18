"""idtech: the commands on files built here: text and JSON, extraction and its refusals."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from rea_suite import idtech
from rea_suite.test_idbsp import ENTITIES, build
from rea_suite.test_idmodel import md3
from rea_suite.test_idpack import doom_wad, pak, pk3


class CommandTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.game = self.root / "game"
        self.game.mkdir()
        pk3(self.game / "pak0.pk3", {"maps/a.bsp": b"old", "x/../../evil.txt": b"evil"})
        pk3(self.game / "pak1.pk3", {"maps/a.bsp": b"new"})
        (self.game / "pak0.pak").write_bytes(pak({"sound/hit.wav": b"wav"}))
        (self.game / "doom.wad").write_bytes(doom_wad([("MAP01", b""), ("THINGS", b"1234")]))
        (self.game / "a.bsp").write_bytes(build(b"IBSP", 59, {29: ENTITIES, 2: b"p" * 32}))
        (self.game / "a.md3").write_bytes(md3(["f0"], ["tag_\x1b[2J"], [("body", ["skin"])]))

    def run_command(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = idtech.main(["--caller-cwd", str(self.root), *argv])
        return code, out.getvalue(), err.getvalue()

    def test_a_folder_lists_what_the_game_sees(self) -> None:
        code, out, _ = self.run_command("pk3", "list", "game", "--json")
        result = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(result["load_order"], ["pak0.pk3", "pak1.pk3"])
        self.assertEqual(result["overridden"], 1)
        row = next(f for f in result["files"] if f["name"] == "maps/a.bsp")
        self.assertEqual((row["archive"], row["overrides"]), ("pak1.pk3", ["pak0.pk3"]))
        code, out, _ = self.run_command("pk3", "list", "game", "--all", "--glob", "maps/*")
        self.assertEqual(len(out.splitlines()), 2)

    def test_extraction_takes_the_winning_copy_and_stays_in_the_output(self) -> None:
        code, _, _ = self.run_command("pk3", "extract", "game", "*", "--out", "out")
        self.assertEqual(code, 0)
        self.assertEqual((self.root / "out/maps/a.bsp").read_bytes(), b"new")
        written = sorted(p.relative_to(self.root).as_posix() for p in self.root.rglob("evil.txt"))
        self.assertEqual(written, ["out/x/.%2E/.%2E/evil.txt"])

    def test_an_output_inside_the_archives_folder_is_refused(self) -> None:
        for argv in (("pk3", "extract", "game", "*"), ("pak", "extract", "game/pak0.pak", "*")):
            code, _, err = self.run_command(*argv, "--out", "game/out")
            self.assertEqual(code, 2)
            self.assertIn("inside the archive's folder", err)
        self.assertFalse((self.game / "out").exists())

    def test_a_pak_and_a_wad_list_and_extract(self) -> None:
        code, out, _ = self.run_command("pak", "info", "game/pak0.pak", "--json")
        self.assertEqual(json.loads(out), {"format": "Quake PAK", "entries": 1, "size": 3, "packed_size": 3})  # fmt: skip
        self.run_command("pak", "extract", "game/pak0.pak", "sound/*", "--out", "out")
        self.assertEqual((self.root / "out/sound/hit.wav").read_bytes(), b"wav")
        code, out, _ = self.run_command("wad", "list", "game/doom.wad")
        self.assertEqual((code, len(out.splitlines())), (0, 2))
        self.run_command("wad", "extract", "game/doom.wad", "things", "--out", "out")
        self.assertEqual((self.root / "out/00001_THINGS").read_bytes(), b"1234")
        code, _, _ = self.run_command("wad", "list", "game/doom.wad", "--glob", "nothing")
        self.assertEqual(code, 1)

    def test_a_map_gives_its_header_its_lumps_and_its_entities(self) -> None:
        _, out, _ = self.run_command("bsp", "info", "game/a.bsp", "--json")
        info = json.loads(out)
        self.assertEqual((info["version"], info["game"], info["lumps"], info["lump_order"], info["entity_lump"]),
                         (59, "Call of Duty", 33, "size, offset", 29))  # fmt: skip
        _, out, _ = self.run_command("bsp", "list", "game/a.bsp", "--json")
        planes = json.loads(out)["lump_table"][2]
        self.assertEqual((planes["name"], planes["size"], planes["count"]), ("planes", 32, 2))
        _, out, _ = self.run_command("bsp", "entities", "game/a.bsp", "--json")
        self.assertEqual(json.loads(out)[0]["message"], "A {test} map")
        _, out, _ = self.run_command("bsp", "list", "game/a.bsp")
        self.assertIn("2 of 16 bytes", out)
        code, _, _ = self.run_command("bsp", "extract", "game/a.bsp", "entities", "-o", "ents.txt")
        self.assertEqual((code, (self.root / "ents.txt").read_bytes()), (0, ENTITIES))

    def test_a_models_text_is_printed_safely(self) -> None:
        code, out, _ = self.run_command("model", "info", "game/a.md3")
        self.assertEqual(code, 0)
        self.assertIn("tag tag_\\x1b[2J", out)
        self.assertNotIn("\x1b", out)
        _, out, _ = self.run_command("model", "info", "game/a.md3", "--json")
        self.assertEqual(json.loads(out)["surface_list"][0]["shaders"][0]["name"], "skin")

    def test_a_wrong_file_is_an_error_not_a_traceback(self) -> None:
        for argv in (("bsp", "info", "game/doom.wad"), ("pak", "list", "game/doom.wad"),
                     ("model", "info", "game/a.bsp"), ("wad", "info", "missing.wad")):  # fmt: skip
            code, _, err = self.run_command(*argv)
            self.assertEqual(code, 2)
            self.assertTrue(err.startswith("idtech: "))


if __name__ == "__main__":
    unittest.main()
