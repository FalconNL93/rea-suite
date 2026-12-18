"""The `rea-suite unreal package` commands on synthetic levels built here (Unreal Engine 3 and
Unreal Engine 2): every command's text and JSON, an export named three ways, and the errors a
person sees."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from rea_suite import unreal, unrealpkg
from rea_suite.test_unrealpkg import Builder, CompactBuilder, compressed
from rea_suite.test_unrealprops import CompactTags, Tags
from rea_suite.unrealpkg import RF_HAS_STACK


def level() -> bytes:
    """A world with a level of two actors (one placed, one with defaults) and an empty slot."""
    b = Builder()
    t = Tags(b)
    classes = {name: b.add_import("Core", "Class", -5, name) for name in ("World", "Level", "InterpActor", "PlayerStart")}  # fmt: skip
    b.add_import("Core", "Package", 0, "Engine")
    frame = b.pack("iiIHii", -1, -1, 8, 0, 0, -1)
    placed = (
        t.struct("Location", "Vector", b.pack("3f", 1.0, -2.5, 300.0))
        + t.struct("Rotation", "Rotator", b.pack("3i", 0, 16384, 0))
        + t.float("DrawScale", 0.8)
        + t.tag("Tag", "NameProperty", b.name("Evil\x1b[2JDoor"))
        + t.array("Touching", 40, b.pack("40i", *[1] * 40))
        + t.end()
    )
    world = b.export(classes["World"], 0, "TheWorld", b.pack("i", 0) + t.end())
    actors = b.pack("ii3i", 2, 3, 4, 0, 3)
    b.export(classes["Level"], world, "PersistentLevel", b.pack("i", 0) + t.end() + actors)
    b.export(classes["InterpActor"], 2, "InterpActor", frame + b.pack("i", 5) + placed, RF_HAS_STACK, number=1)  # fmt: skip
    b.export(classes["PlayerStart"], 2, "PlayerStart", frame + b.pack("i", 6) + t.end(), RF_HAS_STACK, number=1)  # fmt: skip
    mesh = b.add_import("Core", "Class", -5, "StaticMesh")
    bounds = b.pack("7fi", 0.0, -149.5, 10.0, 500.0, 0.25, 500.0, 707.5, 0)
    b.export(mesh, 0, "Plane", b.pack("i", 7) + t.end() + bounds + b"the rest of the mesh")
    return b.plain()


def old_level(version: int = 128) -> bytes:
    """An Unreal Engine 1 or 2 map: a level of two actors, one placed, and an empty slot."""
    b = CompactBuilder(version)
    t = CompactTags(b)
    classes = {name: b.add_import("Core", "Class", -4, name) for name in ("Level", "Mover", "PlayerStart")}  # fmt: skip
    b.add_import("Core", "Package", 0, "Engine")
    frame = b.index(-2) + b.index(-2) + b.pack("Qi", 8, 0) + b.index(0)
    placed = (
        t.struct("Location", "Vector", b.pack("3f", 1.0, -2.5, 300.0))
        + t.struct("Rotation", "Rotator", b.pack("3i", 0, 16384, 0))
        + t.float("DrawScale", 0.8)
        + t.tag("Tag", "NameProperty", b.name("Evil\x1b[2JDoor"))
        + t.end()
    )
    actors = b.pack("ii", 3, 3) + b.index(3) + b.index(0) + b.index(2)
    b.export(classes["Level"], 0, "MyLevel", t.end() + actors + b"the URL")
    b.export(classes["Mover"], 1, "Mover0", frame + placed, unrealpkg.RF_HAS_STACK_32)
    b.export(classes["PlayerStart"], 1, "PlayerStart0", t.end())
    return b.plain()


class Commands(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.plain = level()
        (self.dir / "Menu.xxx").write_bytes(compressed(self.plain, "lzx"))

    def run_command(self, *args: str, file: str = "Menu.xxx") -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = unreal.main(["--caller-cwd", str(self.dir), "package", args[0], file, *args[1:]])
        return code, out.getvalue(), err.getvalue()

    def json_of(self, *args: str, file: str = "Menu.xxx"):
        code, out, _ = self.run_command(*args, "--json", file=file)
        self.assertEqual(code, 0)
        return json.loads(out)

    def test_info(self) -> None:
        code, out, _ = self.run_command("info")
        self.assertEqual(code, 0)
        self.assertIn("big-endian: version 756, licensee 0, engine 7026, cooker 113", out)
        self.assertIn("5 exports at", out)
        self.assertIn("compression: lzx", out)
        self.assertIn(f"plain package {len(self.plain):,} bytes", out)
        info = self.json_of("info")
        self.assertEqual((info["version"], info["compression"]), (756, "lzx"))
        self.assertEqual(info["exports"]["count"], 5)
        self.assertEqual(info["additional_packages"], ["Other"])

    def test_decompress_writes_the_plain_package(self) -> None:
        code, out, _ = self.run_command("decompress", "-o", "Menu.plain")
        self.assertEqual(code, 0)
        self.assertEqual((self.dir / "Menu.plain").read_bytes(), self.plain)
        self.assertIn("lzx ->", out)
        self.assertEqual(self.json_of("info", file="Menu.plain")["compression"], "none")

    def test_names_imports_and_exports(self) -> None:
        self.assertEqual(self.json_of("names")[:3], ["None", "Core", "Class"])
        imports = self.json_of("imports")
        self.assertEqual(imports[2], {"import": -3, "class": "Core.Class", "path": "Engine.InterpActor"})  # fmt: skip
        code, out, _ = self.run_command("exports")
        self.assertEqual((code, len(out.splitlines())), (0, 5))
        self.assertRegex(
            out, r"(?m)^ +2 InterpActor +\d+ TheWorld\.PersistentLevel\.InterpActor_0$"
        )
        only = self.json_of("exports", "--class", "interpactor")
        self.assertEqual([(r["export"], r["path"]) for r in only], [(2, "TheWorld.PersistentLevel.InterpActor_0")])  # fmt: skip
        self.assertEqual(only[0]["flags"], f"{RF_HAS_STACK:#018x}")

    def test_props_by_number_name_and_path(self) -> None:
        for spec in ("2", "InterpActor_0", "TheWorld.PersistentLevel.InterpActor_0"):
            with self.subTest(spec=spec):
                decoded = self.json_of("props", spec)
                self.assertEqual((decoded["export"], decoded["class"]), (2, "InterpActor"))
                self.assertEqual(decoded["properties"][2], {"name": "DrawScale", "type": "FloatProperty", "value": 0.800000011920929})  # fmt: skip
        code, out, _ = self.run_command("props", "2")
        self.assertEqual(code, 0)
        self.assertIn("InterpActor TheWorld.PersistentLevel.InterpActor_0 (export 2,", out)
        self.assertIn("  Location  (StructProperty Vector)  x=1 y=-2.5 z=300", out)
        self.assertIn("  Rotation  (StructProperty Rotator)  pitch=0 yaw=16384 roll=0", out)
        self.assertIn("  Touching  (ArrayProperty)  40 items, read as object", out)
        self.assertIn("... 8 more (--json gives all)", out)
        self.assertIn("native tail: 20 bytes", self.run_command("props", "PersistentLevel")[1])

    def test_props_prints_a_static_meshs_bounds(self) -> None:
        out = self.run_command("props", "Plane")[1]
        self.assertIn("native tail: 52 bytes at 0xc of the object", out)
        self.assertIn("  bounds origin  x=0 y=-149.5 z=10", out)
        self.assertIn("  bounds box_extent  x=500 y=0.25 z=500", out)
        self.assertIn("  bounds sphere_radius  707.5", out)
        self.assertEqual(self.json_of("props", "Plane")["tail"]["value"]["rest_offset"], 44)

    def test_a_targets_text_is_printed_escaped(self) -> None:
        _, out, _ = self.run_command("props", "2")
        self.assertIn("Tag  (NameProperty)  Evil\\x1b[2JDoor", out)
        self.assertNotIn("\x1b", out + self.run_command("names")[1])

    def test_extract_writes_an_exports_bytes(self) -> None:
        code, out, _ = self.run_command("extract", "PersistentLevel", "-o", "level.bin")
        self.assertEqual(code, 0)
        self.assertIn("export 1 TheWorld.PersistentLevel: 32 bytes", out)
        self.assertEqual((self.dir / "level.bin").read_bytes()[-12:], bytes([0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 3]))  # fmt: skip

    def test_actors_in_the_levels_order_with_their_placement(self) -> None:
        rows = self.json_of("actors")
        self.assertEqual([(r["export"], r["class"], r["name"]) for r in rows], [(3, "PlayerStart", "PlayerStart_0"), (2, "InterpActor", "InterpActor_0")])  # fmt: skip
        self.assertNotIn("Location", rows[0])
        self.assertEqual(rows[1]["Location"], {"x": 1.0, "y": -2.5, "z": 300.0})
        self.assertEqual(rows[1]["Rotation"], {"pitch": 0, "yaw": 16384, "roll": 0})
        code, out, _ = self.run_command("actors", "--class", "InterpActor")
        self.assertEqual((code, len(out.splitlines())), (0, 1))
        self.assertIn("Location=(x=1 y=-2.5 z=300)  Rotation=(pitch=0 yaw=16384 roll=0)  DrawScale=0.800000012", out)  # fmt: skip

    def test_the_same_commands_read_an_unreal_engine_2_map(self) -> None:
        (self.dir / "DM-Old.ut2").write_bytes(old_level())
        code, out, _ = self.run_command("info", file="DM-Old.ut2")
        self.assertEqual(code, 0)
        self.assertIn("Unreal Engine 2 or 2.5 package, little-endian: version 128, licensee 29\n", out)  # fmt: skip
        self.assertIn("generation: 3 exports, 18 names\n", out)
        self.assertIn("compression: none; plain package", out)
        self.assertNotIn("folder", out)
        info = self.json_of("info", file="DM-Old.ut2")
        self.assertEqual((info["engine"], info["version"], info["licensee"]), ("2 or 2.5", 128, 29))
        exports = self.json_of("exports", "--class", "mover", file="DM-Old.ut2")
        self.assertEqual([(r["export"], r["path"], r["flags"]) for r in exports], [(1, "MyLevel.Mover0", "0x02000000")])  # fmt: skip
        out = self.run_command("props", "Mover0", file="DM-Old.ut2")[1]
        self.assertIn("Mover MyLevel.Mover0 (export 1, ", out)
        self.assertNotIn("net index", out)
        self.assertIn("  Location  (StructProperty Vector)  x=1 y=-2.5 z=300", out)
        self.assertIn("Tag  (NameProperty)  Evil\\x1b[2JDoor", out)
        rows = self.json_of("actors", file="DM-Old.ut2")
        self.assertEqual([(r["export"], r["class"], r["name"]) for r in rows], [(2, "PlayerStart", "PlayerStart0"), (1, "Mover", "Mover0")])  # fmt: skip
        self.assertEqual(rows[1]["Rotation"], {"pitch": 0, "yaw": 16384, "roll": 0})
        code, _, _ = self.run_command("extract", "MyLevel", "-o", "level.bin", file="DM-Old.ut2")
        self.assertEqual((code, (self.dir / "level.bin").read_bytes()[-7:]), (0, b"the URL"))
        code, out, _ = self.run_command("decompress", "-o", "same.ut2", file="DM-Old.ut2")
        self.assertEqual((self.dir / "same.ut2").read_bytes(), old_level())

    def test_an_unreal_engine_1_map_has_the_same_commands(self) -> None:
        (self.dir / "DM-Older.unr").write_bytes(old_level(61))
        code, out, _ = self.run_command("info", file="DM-Older.unr")
        self.assertEqual(code, 0)
        self.assertIn("Unreal Engine 1 package, little-endian: version 61, licensee 29\n", out)
        self.assertEqual(len(self.json_of("actors", file="DM-Older.unr")), 2)
        self.assertEqual(self.json_of("names", file="DM-Older.unr")[:3], ["None", "Core", "Class"])

    def test_errors_are_one_line_and_exit_2(self) -> None:
        (self.dir / "notes.txt").write_bytes(b"not a package")
        (self.dir / "NoLevel.upk").write_bytes(Builder().plain())
        packed = bytearray(old_level())
        packed[16:20] = (1 << 24).to_bytes(4, "little")  # the name table's offset
        (self.dir / "Packed.u").write_bytes(packed)
        for args, file, message in (
            (
                ("info",),
                "Packed.u",
                "unreal: package version 128, licensee 29: the name table is at 0x1000000, past",
            ),
            (("info",), "missing.xxx", "No such file"),
            (("info",), "notes.txt", "unreal: no Unreal package"),
            (("props", "Nobody"), "Menu.xxx", "unreal: no export named Nobody"),
            (("actors",), "NoLevel.upk", "unreal: no Level in this package"),
        ):
            with self.subTest(args=args, file=file):
                code, out, err = self.run_command(*args, file=file)
                self.assertEqual((code, out), (2, ""))
                self.assertIn(message, err)
                self.assertEqual(len(err.splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
