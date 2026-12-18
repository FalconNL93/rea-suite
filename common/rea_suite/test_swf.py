"""swf on synthetic movies built here (the layout swf.py describes): the header in each signature,
a sprite with named instances, a button, a text field, labels and scripts, imports from a second
movie, and files it must refuse or read around. No game data."""

from __future__ import annotations

import struct
import unittest
import zlib

from rea_suite import swf
from rea_suite.swf import SwfError

PX = swf.TWIPS


class Bits:
    """Bit fields, first bit first, padded to a whole byte."""

    def __init__(self) -> None:
        self.bits: list[int] = []

    def add(self, value: int, count: int) -> Bits:
        self.bits += [value >> i & 1 for i in reversed(range(count))]
        return self

    def bytes(self) -> bytes:
        bits = self.bits + [0] * (-len(self.bits) % 8)
        return bytes(int("".join(map(str, bits[i : i + 8])), 2) for i in range(0, len(bits), 8))


def rect(x: float, y: float, width: float, height: float) -> bytes:
    """A RECT from pixels."""
    b = Bits().add(20, 5)
    for value in (x, x + width, y, y + height):
        b.add(int(value * PX), 20)
    return b.bytes()


def matrix(x: float = 0, y: float = 0, scale: float | None = None) -> bytes:
    """A MATRIX that scales (both axes alike) and then moves by pixels."""
    b = Bits()
    if scale is None:
        b.add(0, 1)
    else:
        b.add(1, 1).add(24, 5).add(int(scale * 65536), 24).add(int(scale * 65536), 24)
    b.add(0, 1).add(22, 5).add(int(x * PX), 22).add(int(y * PX), 22)
    return b.bytes()


def tag(code: int, data: bytes = b"", long: bool = False) -> bytes:
    if len(data) < 63 and not long:
        return struct.pack("<H", code << 6 | len(data)) + data
    return struct.pack("<HI", code << 6 | 63, len(data)) + data


def text(value: str) -> bytes:
    return value.encode() + b"\0"


def place(depth: int, character: int | None = None, at: bytes | None = None, name: str = "",
          clip_script: bool = False) -> bytes:  # fmt: skip
    """A PlaceObject2. Without a character it moves what is at the depth."""
    flags = (character is None) | (character is not None) << 1 | (at is not None) << 2
    flags |= bool(name) << 5 | clip_script << 7
    data = struct.pack("<BH", flags, depth)
    data += struct.pack("<H", character) if character is not None else b""
    data += (at or b"") + (text(name) if name else b"")
    return tag(26, data + (bytes(6) if clip_script else b""))


SHOW, END = tag(1), tag(0)
STOP = b"\x07\0"  # ActionStop, then the end of the actions


def label(name: str) -> bytes:
    return tag(43, text(name))


def shape(number: int, bounds: bytes) -> bytes:
    return tag(2, struct.pack("<H", number) + bounds + bytes(3))


def edit_text(number: int, bounds: bytes, variable: str, first: str) -> bytes:
    flags = 0x80 | 0x08 | 0x1000  # has text, read only, no select
    return tag(37, struct.pack("<H", number) + bounds + struct.pack("<H", flags) + text(variable) + text(first))  # fmt: skip


def sprite(number: int, frames: int, tags: bytes) -> bytes:
    return tag(39, struct.pack("<HH", number, frames) + tags + END)


def button(number: int, character: int, at: bytes) -> bytes:
    """A DefineButton2 with an up and a hit record of one shape, and a script on release."""
    color = Bits().add(0, 2).add(0, 4).bytes()
    records = b"".join(
        bytes([states]) + struct.pack("<HH", character, 1) + at + color for states in (0x01, 0x08)
    )
    script = struct.pack("<HH", 0, 1 << 3) + STOP
    return tag(34, struct.pack("<HBH", number, 0, 2 + len(records) + 1) + records + b"\0" + script)


def exports(*pairs: tuple[int, str]) -> bytes:
    return tag(56, struct.pack("<H", len(pairs)) + b"".join(struct.pack("<H", n) + text(name) for n, name in pairs))  # fmt: skip


def exporter_info(name: str) -> bytes:
    """Scaleform's ExporterInfo as version 3 writes it."""
    return tag(
        1000, struct.pack("<HIH", 0x036E, 0, 13) + b"\0" + bytes([len(name)]) + name.encode()
    )


def movie(tags: bytes, signature: bytes = b"GFX", version: int = 8, frames: int = 1,
          stage: tuple[float, float] = (1280, 720)) -> bytes:  # fmt: skip
    body = rect(0, 0, *stage) + struct.pack("<HH", 30 << 8, frames) + tags + END
    size = struct.pack("<I", 8 + len(body))
    if signature in (b"CWS", b"CFX"):
        body = zlib.compress(body)
    return signature + bytes([version]) + size + body


def widget_tags() -> bytes:
    """A button clip as a menu has it: a background shape and a text field, two frames with a
    label each, a script on the second; exported as `MenuButton` with a class script."""
    inside = (
        place(1, 1, matrix(), "bg") + place(2, 2, matrix(10, 2), "textField") + label("up")
        + SHOW + label("over") + tag(12, STOP) + tag(12, STOP) + SHOW
    )  # fmt: skip
    return (
        shape(1, rect(0, 0, 100, 20)) + edit_text(2, rect(0, 0, 80, 16), "caption", "Play")
        + sprite(4, 2, inside) + exports((4, "MenuButton"), (1, "Plate")) + tag(59, struct.pack("<H", 4) + STOP)
    )  # fmt: skip


def menu(signature: bytes = b"GFX") -> bytes:
    """A menu: two placed buttons of one clip (the second at twice the size, moved on frame 2),
    and a DefineButton2 over the same shape."""
    tags = (
        exporter_info("menu") + widget_tags() + button(3, 1, matrix(5, 5))
        + label("init") + place(1, 4, matrix(100, 50), "btnPlay", clip_script=True)
        + place(2, 4, matrix(100, 90, scale=2), "btnQuit") + place(3, 3, matrix(600, 10), "back")
        + SHOW + place(2, at=matrix(300, 90, scale=2)) + tag(12, STOP) + SHOW
    )  # fmt: skip
    return movie(tags, signature, frames=2)


def box(x: float, y: float, width: float, height: float) -> dict:
    return {"x": x, "y": y, "width": width, "height": height}


class Header(unittest.TestCase):
    def test_every_signature_reads_the_same_movie(self) -> None:
        for signature in (b"GFX", b"CFX", b"FWS", b"CWS"):
            with self.subTest(signature=signature):
                m = swf.read(menu(signature))
                self.assertEqual((m.signature, m.version), (signature.decode(), 8))
                self.assertEqual(m.compressed, signature in (b"CFX", b"CWS"))
                self.assertEqual(swf.pixels(m.stage), box(0, 0, 1280, 720))
                self.assertEqual((m.frame_rate, m.frame_count, m.root.frames), (30, 2, 2))
                self.assertEqual(m.notes, [])

    def test_as_swf_swaps_only_the_signature(self) -> None:
        for ours, flash in ((b"GFX", b"FWS"), (b"CFX", b"CWS"), (b"FWS", b"FWS")):
            data = menu(ours)
            self.assertEqual(swf.as_swf(data), flash + data[3:])

    def test_the_exporters_tag_is_named_and_read(self) -> None:
        data = swf.tree(swf.read(menu()))
        self.assertEqual(data["tags"]["ExporterInfo"], 1)
        self.assertEqual(data["exporter"], {"version": "0x036e", "flags": 0, "image_format": 13,
                                            "prefix": "", "name": "menu"})  # fmt: skip

    def test_an_unknown_tag_is_counted_by_its_code(self) -> None:
        data = swf.tree(swf.read(movie(tag(999, b"abc") + SHOW)))
        self.assertEqual(data["tags"]["Tag999"], 1)


class Tree(unittest.TestCase):
    def setUp(self) -> None:
        self.data = swf.tree(swf.read(menu()))
        self.placed = {n["name"]: n for n in self.data["root"]["children"]}

    def test_named_instances_with_depths_and_boxes_in_movie_pixels(self) -> None:
        play, leave = self.placed["btnPlay"], self.placed["btnQuit"]
        self.assertEqual((play["depth"], play["kind"], play["character"]), (1, "sprite", 4))
        self.assertEqual(play["bounds"], box(100, 50, 100, 20))
        self.assertEqual(play["position"], {"x": 100, "y": 50})
        self.assertEqual(leave["bounds"], box(100, 90, 200, 40))
        self.assertEqual(leave["matrix"], {"a": 2, "b": 0, "c": 0, "d": 2, "x": 100, "y": 90})
        self.assertTrue(play["clip_actions"])
        self.assertNotIn("clip_actions", leave)

    def test_a_clips_children_go_through_the_matrices_around_them(self) -> None:
        inside = {n["name"]: n for n in self.placed["btnQuit"]["children"]}
        self.assertEqual(inside["bg"]["bounds"], box(100, 90, 200, 40))
        self.assertEqual(inside["textField"]["bounds"], box(120, 94, 160, 32))
        self.assertEqual((inside["textField"]["variable"], inside["textField"]["text"]), ("caption", "Play"))  # fmt: skip

    def test_a_move_is_counted_with_the_box_it_ends_at(self) -> None:
        leave = self.placed["btnQuit"]
        self.assertEqual((leave["moves"], leave["last_bounds"]), (1, box(300, 90, 200, 40)))
        self.assertNotIn("moves", self.placed["btnPlay"])

    def test_labels_scripts_and_linkage_of_a_clip(self) -> None:
        play = self.placed["btnPlay"]
        self.assertEqual(play["labels"], [{"frame": 1, "name": "up"}, {"frame": 2, "name": "over"}])
        self.assertEqual(play["actions"], [2])  # two DoActions on one frame are one entry
        self.assertEqual(play["export"], "MenuButton")
        clip = self.data["characters"]["4"]
        self.assertEqual((clip["frames"], clip["init_action"]), (2, True))
        self.assertEqual(self.data["root"]["labels"], [{"frame": 1, "name": "init"}])
        self.assertEqual(self.data["root"]["actions"], [2])

    def test_every_export_keeps_its_own_name(self) -> None:
        characters = self.data["characters"]
        self.assertEqual((characters["4"]["export"], characters["1"]["export"]), ("MenuButton", "Plate"))  # fmt: skip

    def test_a_button_has_its_hit_rectangle_and_its_events(self) -> None:
        back = self.placed["back"]
        self.assertEqual((back["kind"], back["bounds"]), ("button", box(605, 15, 100, 20)))
        definition = self.data["characters"]["3"]
        self.assertEqual(definition["events"], ["release"])
        self.assertEqual([r["states"] for r in definition["records"]], [["up"], ["hit"]])

    def test_a_text_field_has_its_rectangle_variable_and_flags(self) -> None:
        field = self.data["characters"]["2"]
        self.assertEqual(field["bounds"], box(0, 0, 80, 16))
        self.assertEqual((field["variable"], field["text"]), ("caption", "Play"))
        self.assertTrue(field["read_only"] and field["no_select"])

    def test_place_object_3_reads_its_class_name_and_name(self) -> None:
        data = struct.pack("<BBH", 0x26, 0x08, 7) + text("gfx.Widget") + struct.pack("<H", 1)
        tags = shape(1, rect(0, 0, 10, 10)) + tag(70, data + matrix(3, 4) + text("icon")) + SHOW
        node = swf.tree(swf.read(movie(tags)))["root"]["children"][0]
        self.assertEqual((node["name"], node["class_name"], node["depth"]), ("icon", "gfx.Widget", 7))  # fmt: skip
        self.assertEqual(node["bounds"], box(3, 4, 10, 10))

    def test_a_long_tag_header_reads_as_a_short_one(self) -> None:
        tags = tag(2, struct.pack("<H", 1) + rect(0, 0, 10, 10) + bytes(3), long=True)
        tags += place(1, 1, matrix(), "a") + SHOW
        self.assertEqual(swf.tree(swf.read(movie(tags)))["root"]["children"][0]["bounds"], box(0, 0, 10, 10))  # fmt: skip

    def test_a_removed_clip_is_not_moved_by_a_later_place(self) -> None:
        tags = shape(1, rect(0, 0, 10, 10)) + place(1, 1, matrix(), "a") + SHOW
        tags += tag(28, struct.pack("<H", 1)) + place(1, at=matrix(50, 0)) + SHOW
        self.assertNotIn("moves", swf.tree(swf.read(movie(tags, frames=2)))["root"]["children"][0])


class Imports(unittest.TestCase):
    """A menu that takes its button from a second movie, as a game's menus take theirs from a
    components movie."""

    def setUp(self) -> None:
        imports = tag(71, text("widgets.swf") + b"\x01\0" + struct.pack("<H", 1) + struct.pack("<H", 9) + text("MenuButton"))  # fmt: skip
        self.menu = movie(imports + place(1, 9, matrix(40, 60), "btnPlay") + SHOW)
        self.library = movie(widget_tags() + SHOW)

    def test_an_import_alone_has_a_name_and_a_place_but_no_box(self) -> None:
        node = swf.tree(swf.read(self.menu))["root"]["children"][0]
        self.assertEqual((node["kind"], node["import"], node["from"]), ("import", "MenuButton", "widgets.swf"))  # fmt: skip
        self.assertEqual(node["position"], {"x": 40, "y": 60})
        self.assertNotIn("bounds", node)

    def test_with_its_library_the_import_is_the_clip_it_names(self) -> None:
        m = swf.read(self.menu)
        m.libraries[swf.library_key("Widgets.SWF")] = swf.read(self.library)
        node = swf.tree(m)["root"]["children"][0]
        self.assertEqual((node["kind"], node["import"], node["bounds"]), ("sprite", "MenuButton", box(40, 60, 100, 20)))  # fmt: skip
        self.assertEqual([c["name"] for c in node["children"]], ["bg", "textField"])
        self.assertEqual(node["children"][1]["bounds"], box(50, 62, 80, 16))


class Refusals(unittest.TestCase):
    def test_a_file_that_is_no_movie(self) -> None:
        for data in (b"", b"PK\x03\x04 not a movie", b"GFX\x08"):
            with self.assertRaises(SwfError):
                swf.read(data)
        with self.assertRaises(SwfError):
            swf.as_swf(b"RIFF....")

    def test_a_compressed_movie_that_does_not_unpack(self) -> None:
        with self.assertRaisesRegex(SwfError, "does not unpack"):
            swf.read(b"CFX\x08" + struct.pack("<I", 100) + b"not zlib at all")

    def test_a_tag_that_passes_the_end(self) -> None:
        data = movie(tag(2, bytes(40)))
        with self.assertRaisesRegex(SwfError, "passes the end"):
            swf.read(data[:-20])

    def test_a_damaged_tag_is_a_note_and_the_rest_is_read(self) -> None:
        bad = tag(56, struct.pack("<H", 3) + struct.pack("<H", 1) + text("only one"))
        m = swf.read(movie(shape(1, rect(0, 0, 10, 10)) + bad + place(1, 1, matrix(), "a") + SHOW))
        self.assertEqual(len(m.notes), 1)
        self.assertIn("ExportAssets", m.notes[0])
        self.assertEqual(swf.tree(m)["root"]["children"][0]["name"], "a")

    def test_a_clip_inside_itself_is_not_followed(self) -> None:
        tags = (
            sprite(4, 1, place(1, 4, matrix(), "again") + SHOW)
            + place(1, 4, matrix(), "top")
            + SHOW
        )
        top = swf.tree(swf.read(movie(tags)))["root"]["children"][0]
        self.assertIn("not followed", top["children"][0]["note"])
        self.assertNotIn("bounds", top)


if __name__ == "__main__":
    unittest.main()
