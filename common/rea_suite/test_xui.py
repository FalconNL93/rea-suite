"""XUI scenes and archives that the tests build; REA_XBOX360_XUI_SAMPLE=<folder> reads real scenes."""

from __future__ import annotations

import io
import json
import os
import struct
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from rea_suite import containers, xbox360, xui, xuiz


def scene(data: bytes, strings=(), vectors=(), points=b"", totals: int | None = None) -> bytes:
    """An XUIB file around the DATA section's bytes."""
    text = b"".join(struct.pack(">H", len(s)) + s.encode("utf-16-be") for s in strings)
    parts = [
        (b"STRN", text),
        (b"VECT", b"".join(struct.pack(">3f", *v) for v in vectors)),
        (b"CUST", points),
        (b"DATA", data),
    ]
    extra = b"" if totals is None else struct.pack(">10I", totals, *([0] * 9))
    at = 20 + len(extra) + 12 * len(parts)
    table = body = b""
    for tag, content in parts:
        table += struct.pack(">4sII", tag, at + len(body), len(content))
        body += content
    head = struct.pack(">4sIIHIH", b"XUIB", 5, len(extra) // 40, 12, at + len(body), len(parts))
    return head + extra + table + body


# class XuiGroup (1) with the child XuiFigure (2) named Box (3), and the frame Show (4)
STRINGS = ("XuiGroup", "XuiFigure", "Box", "Show")
FIGURE = (
    struct.pack(">HBH", 2, 1, 6)  # class, flags, 6 values
    + struct.pack(">BBHfI", 2 << 3 | 1, 0b1011, 3, 64.0, 1)  # Id, Width, Position
    + struct.pack(">BB", 2 << 3 | 1, 0b1110)  # Fill, Closed, Points
    + struct.pack(">HBBI", 2, 1 << 3 | 1, 0b1010, 0xFF102030)  # the fill: FillColor and Gradient,
    + struct.pack(">HBB", 2, 0 << 3 | 1, 0b1000)  # whose 2 values are one array of 2 stops
    + struct.pack(">Bff", 2, 0.0, 1.0)
    + struct.pack(">BI", 1, 0)
)
TIMELINE = (
    struct.pack(">I", 1)
    + struct.pack(">HIBH", 4, 1, 1, 0)
    + struct.pack(">IHI", 1, 3, 2)  # one track on Box that moves 2 properties
    + struct.pack(">BBB", 1, 1, 6)  # Opacity: one level above the class
    + struct.pack(">BBBBBI", 0x83, 0, 1, 3, 3, 1)  # Fill.Gradient.StopPos[1]
    + struct.pack(">I", 2)
    + struct.pack(">IBbbbff", 0, 0, 0, 0, 50, 0.0, 0.5)
    + struct.pack(">IBbbbff", 20, 2, 100, -100, 50, 1.0, 1.0)
)
ROOT = struct.pack(">HBI", 1, 6, 1)
POINTS = struct.pack(">IffI", 12 + 24, 64.0, 2.0, 1) + struct.pack(">6f", 0, 0, 1, 0, 2, 0)


def sample(**changes) -> bytes:
    values = {"strings": STRINGS, "vectors": [(0, 0, 0), (1, 2, 3)], "points": POINTS}
    return scene(ROOT + FIGURE + TIMELINE, **{**values, **changes})


class SceneTests(unittest.TestCase):
    def test_objects_properties_and_points(self) -> None:
        root = xui.read(sample())
        self.assertEqual(root["class"], "XuiGroup")
        box = root["children"][0]
        self.assertEqual((box["Id"], box["Width"], box["Position"]), ("Box", 64.0, [1, 2, 3]))
        self.assertEqual(box["Fill"], {"FillColor": "#ff102030", "Gradient": {"StopPos": [0, 1]}})
        self.assertEqual(box["Points"], {"width": 64, "height": 2, "points": [[0, 0, 1, 0, 2, 0]]})

    def test_frames_and_keys(self) -> None:
        root = xui.read(sample())
        self.assertEqual(root["frames"], [{"name": "Show", "time": 1, "command": "stop"}])
        track = root["tracks"][0]
        self.assertEqual(track["target"], "Box")
        self.assertEqual(track["properties"], ["Opacity", "Fill.Gradient.StopPos[1]"])
        self.assertEqual(
            track["keys"],
            [
                {"time": 0, "interpolation": "linear", "values": [0.0, 0.5]},
                {
                    "time": 20,
                    "interpolation": "ease",
                    "ease": [100, -100, 50],
                    "values": [1.0, 1.0],
                },
            ],
        )

    def test_the_object_total_is_checked(self) -> None:
        self.assertEqual(xui.read(sample(totals=2))["class"], "XuiGroup")
        with self.assertRaisesRegex(ValueError, "2 objects read, and the header says 3"):
            xui.read(sample(totals=3))

    def test_a_contradiction_names_the_class_and_the_offset(self) -> None:
        good = sample()
        at = good.index(FIGURE[:5])
        for change, message in (
            ({"strings": ("XuiGroup", "XuiOdd", "Box", "Show")}, "XuiOdd at 0x.*class table"),
            ({"strings": STRINGS[:2]}, "XuiFigure at 0x.*string 3 of 2"),
            ({"vectors": []}, "VECT 1 is outside"),
            ({"points": b""}, "figure points 0 are outside"),
            ({"points": struct.pack(">IffI", 36, 0, 0, 2) + bytes(24)}, "2 points do not fit"),
        ):
            with self.subTest(message), self.assertRaisesRegex(ValueError, message):
                xui.read(sample(**change))
        wrong = good[: at + 4] + b"\x07" + good[at + 5 :]
        with self.assertRaisesRegex(ValueError, "XuiFigure at 0x.*the 7 values"):
            xui.read(wrong)
        with self.assertRaisesRegex(ValueError, "1 bytes are left"):
            xui.read(scene(struct.pack(">HBB", 1, 0, 0), STRINGS))

    def test_every_cut_and_every_changed_byte_ends_in_a_value_error(self) -> None:
        good = sample()
        for n in range(len(good)):
            with self.assertRaises(ValueError):
                xui.read(good[:n])
            for value in (0, 0xFF):
                try:
                    xui.read(good[:n] + bytes([value]) + good[n + 1 :])
                except ValueError:
                    pass

    def test_a_chain_of_objects_is_bounded(self) -> None:
        with self.assertRaisesRegex(ValueError, "deep"):
            xui.read(scene(struct.pack(">HBI", 1, 2, 1) * 2000, STRINGS))

    def test_every_class_of_the_table_has_its_levels(self) -> None:
        classes = xui.Classes()
        for name in xui.CLASSES:
            levels = classes.levels(name)
            assert levels is not None
            self.assertEqual(levels[0][0].name, "Id", name)

    def test_a_title_adds_its_own_class(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "scene.xur"
            own = Path(folder) / "own.json"
            path.write_bytes(
                scene(
                    struct.pack(">HBH", 1, 1, 1) + b"\0" + struct.pack(">BBB", 1, 1, 1), ["MyThing"]
                )
            )
            own.write_text(json.dumps({"MyThing": ["XuiElement", "Lit:bool"]}))
            out = io.StringIO()
            with redirect_stdout(out):
                code = xbox360.main(["xui", "scene", str(path), "--classes", str(own)])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.getvalue()), {"class": "MyThing", "Lit": True})
            for text in ("[]", '{"A": ["XuiElement"]}', '{"MyThing": ["XuiElement", "Lit:odd"]}'):
                own.write_text(text)
                with self.assertRaises(ValueError):
                    xui.read(path.read_bytes(), xui.Classes.load(own))
            with self.assertRaisesRegex(ValueError, "its own parent"):
                xui.Classes({"A": ("B", ""), "B": ("A", "")}).levels("A")

    @unittest.skipUnless(os.environ.get("REA_XBOX360_XUI_SAMPLE"), "needs a folder of real scenes")
    def test_real_scenes(self) -> None:
        paths = sorted(Path(os.environ["REA_XBOX360_XUI_SAMPLE"]).rglob("*.xur"))
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(str(path)):
                self.assertIn("class", xui.read(path.read_bytes()))


def archive(files: list[tuple[str, bytes]]) -> bytes:
    table = body = b""
    for name, content in files:
        table += struct.pack(">IIB", len(content), len(body), len(name)) + name.encode("utf-16-be")
        body += content
    return struct.pack(">4sIIIIH", b"XUIZ", 1, 0, 0, len(table), len(files)) + table + body


class ArchiveTests(unittest.TestCase):
    def test_files_and_folders(self) -> None:
        opened = xuiz.Xuiz(archive([("a.xur", b"one"), ("art\\b.png", b"second")]))
        tree = opened.tree()
        self.assertEqual([(e.path, e.size) for e in tree.entries if e.is_dir], [("art", 0)])
        with tempfile.TemporaryDirectory() as folder:
            containers.extract(opened, containers.select(tree, []), Path(folder))
            self.assertEqual((Path(folder) / "art/b.png").read_bytes(), b"second")
            self.assertEqual((Path(folder) / "a.xur").read_bytes(), b"one")

    def test_an_unsafe_name_or_offset_is_skipped(self) -> None:
        data = archive([("..\\up", b"x"), ("good", b"y"), ("far", b"z")])
        tree = xuiz.Xuiz(data[:-1]).tree()
        self.assertEqual([e.path for e in tree.entries], ["good"])
        self.assertEqual(len(tree.skipped), 2)

    def test_a_wrong_header_is_refused(self) -> None:
        good = archive([("a", b"x")])
        for data in (b"", b"XUIZ", b"ZZZZ" + good[4:], good[:7] + b"\2" + good[8:]):
            with self.assertRaises(ValueError):
                xuiz.Xuiz(data)
        with self.assertRaisesRegex(ValueError, "cut off"):
            xuiz.Xuiz(good[:24]).tree()


if __name__ == "__main__":
    unittest.main()
