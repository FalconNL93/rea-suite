"""Zones of Infinity Ward's engine on the Xbox 360: the header and string table, rawfiles, images and
compiled menus, on synthetic zones built here to the CoD2 layout (no game bytes)."""

from __future__ import annotations

import contextlib
import io
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from rea_suite import iwmenus, iwzone, xbox360, xenos

LAYOUT = iwzone.LAYOUTS["cod2"]
MENUS = iwmenus.LAYOUTS["cod2"]
INLINE = 0xFFFFFFFF


def be(*words: int) -> bytes:
    return struct.pack(f">{len(words)}I", *words)


def header(strings: list[str], assets: list[tuple[int, int]]) -> bytes:
    out = be(len(strings), INLINE, 0, 0, len(assets), INLINE) + be(*([INLINE] * len(strings)))
    out += b"".join(s.encode() + b"\0" for s in strings)
    return out + b"".join(be(t, p) for t, p in assets)


def rawfile(name_index: int, text: bytes) -> bytes:
    return be(name_index, len(text), INLINE) + text + b"\0"


def image(name_index: int, width: int, height: int) -> tuple[bytes, bytes]:
    """An image record in CoD2's layout with tiled 8888 pixels; the record and its expected RGBA."""
    pb = (width + 31) & ~31
    linear = bytes(
        (x * 9 + y * 5 + c) & 255 for y in range(height) for x in range(width) for c in range(4)
    )
    tiled = bytearray(xenos.level_size(width, height, 4, pb))
    for y in range(height):
        for x in range(width):
            d = xenos.tiled_offset(x, y, pb, 4) * 4
            tiled[d : d + 4] = linear[(y * width + x) * 4 : (y * width + x) * 4 + 4]
    pixels = bytes(tiled)
    record = (
        bytes([3, 0, 0, 0])
        + be(INLINE, 0, len(pixels))
        + struct.pack(">HHHBB", width, height, 1, 3, 0)
    )
    record += be(INLINE, 0, name_index) + pixels
    d0 = 2 | ((pb // 32) << 22) | (1 << 31)
    dwords = [
        d0,
        0x06,
        (width - 1) | ((height - 1) << 13),
        sum(c << (1 + 3 * c) for c in range(4)),
        0,
        1 << 9,
    ]
    trailer = bytes(0x20) + struct.pack("<6I", *dwords)
    return record + trailer, linear


def zone_bytes() -> tuple[bytes, bytes]:
    strings = ["rumble/test", "tex", "default.cfg"]
    rec, rgba = image(2, 32, 8)
    body = header(strings, [(0x17, INLINE), (0x17, INLINE), (4, INLINE)])
    body += rawfile(1, b"RUMBLE\\x\\1") + rawfile(3, b"bind A +attack\r\n") + rec
    return body, rgba


def ff(zone: bytes) -> bytes:
    return be(LAYOUT.version, len(zone), 0, 0, 0) + zlib.compress(zone)


class ZoneReading(unittest.TestCase):
    def test_header_strings_assets(self):
        z = iwzone.Zone(zone_bytes()[0], LAYOUT)
        self.assertEqual(z.strings, ["rumble/test", "tex", "default.cfg"])
        self.assertTrue(z.assets_read)
        self.assertEqual(z.asset_counts(), {0x17: 2, 4: 1})
        self.assertIsNone(z.string(0))
        self.assertEqual(z.string(3), "default.cfg")

    def test_rawfiles(self):
        files = {f.name: f.data for f in iwzone.Zone(zone_bytes()[0], LAYOUT).rawfiles()}
        self.assertEqual(
            files, {"rumble/test": b"RUMBLE\\x\\1", "default.cfg": b"bind A +attack\r\n"}
        )

    def test_images(self):
        body, rgba = zone_bytes()
        images = iwzone.Zone(body, LAYOUT).images()
        self.assertEqual([i.name for i in images], ["tex"])
        f = images[0].fetch
        self.assertEqual((f.format_name, f.width, f.height, f.tiled), ("8_8_8_8", 32, 8, True))
        self.assertEqual(images[0].rgba(), rgba)

    def test_compressed_ff(self):
        body, _ = zone_bytes()
        self.assertEqual(iwzone.unpack(ff(body), LAYOUT), body)
        self.assertEqual(iwzone.unpack(body, LAYOUT), body)
        bad = bytearray(ff(body))
        bad[4:8] = be(len(body) + 1)
        with self.assertRaises(ValueError):
            iwzone.unpack(bytes(bad), LAYOUT)

    def test_unknown_asset_types_are_not_guessed(self):
        data = bytearray(zone_bytes()[0])
        at = data.find(be(0x17, INLINE))
        data[at : at + 4] = be(0x12345678)
        z = iwzone.Zone(bytes(data), LAYOUT)
        self.assertFalse(z.assets_read)
        self.assertEqual(z.assets, [])

    def test_second_list_with_null_pointers(self):
        # Two strings, then a second list of three whose middle pointer is null (no string data).
        body = be(2, INLINE, 3, INLINE, 1, INLINE) + be(INLINE, INLINE) + b"a\0b\0"
        body += (
            be(INLINE, 0, INLINE) + b"tag_origin\0tag_flash\0" + be(0x17, INLINE) + rawfile(1, b"x")
        )
        z = iwzone.Zone(body, LAYOUT)
        self.assertEqual(z.extra_strings, ["tag_origin", "", "tag_flash"])
        self.assertTrue(z.assets_read)
        self.assertEqual(z.asset_counts(), {0x17: 1})

    def test_short_or_wrong(self):
        with self.assertRaises(ValueError):
            iwzone.Zone(b"\0" * 8, LAYOUT)
        with self.assertRaises(ValueError):
            iwzone.Zone(be(2_000_000, INLINE, 0, 0, 0, INLINE), LAYOUT)


def rect(x: float, y: float, w: float, h: float) -> bytes:
    return struct.pack(">4f", x, y, w, h) + be(0, 0)


def window(name: int, r: bytes, client: bytes, background: int = 0) -> bytearray:
    w = bytearray(MENUS.window["background"] + 4)
    w[0:0x60] = r * 4
    w[0x60:0xC0] = client * 4
    w[0xC0:0xC4] = be(name)
    w[0xCC:0xD0] = be(INLINE)
    w[0xE8:0xEC] = be(4)
    w[0x1CC:0x1DC] = struct.pack(">4f", 1, 1, 1, 1)
    w[0x20C:0x210] = be(background)
    return w


def menu_zone() -> bytes:
    strings = [
        "ui_mp/menus.txt",
        "menu_lobby",
        "partylist",
        '"exec" "xpartyready 1" ; "close" "x" ;',
        "@MENU_PLAYERS",
    ]
    m = bytearray(MENUS.menu_size)
    m[: MENUS.window["background"] + 4] = window(2, rect(0, 0, 640, 480), bytes(24))
    for key, value in (("fullScreen", 1), ("itemCount", 1), ("onOpen", 4), ("items", INLINE)):
        m[MENUS.menu[key] : MENUS.menu[key] + 4] = be(value)
    m[MENUS.menu["focusColor"] : MENUS.menu["focusColor"] + 16] = struct.pack(">4f", 1, 0.5, 0, 1)
    it = bytearray(MENUS.item_size)
    it[: MENUS.window["background"] + 4] = window(
        3, rect(424, 76, 192, 339), rect(424, 76, 192, 339)
    )
    for key, value in (("type", 6), ("text", 5), ("parent", 0x82000000), ("typeData", INLINE)):
        it[MENUS.item[key] : MENUS.item[key] + 4] = be(value)
    it[MENUS.item["special"] : MENUS.item["special"] + 4] = struct.pack(">f", 0x12)
    lb = bytearray(MENUS.listbox_size)
    lb[0x34:0x3C] = struct.pack(">2f", 208, 18)
    lb[0x104:0x108] = be(4)
    lb[0x10C:0x110] = be(1)
    body = header(strings, [(0xC, INLINE)])
    body += be(1, 1, INLINE) + be(INLINE) + bytes(m) + be(INLINE) + bytes(it) + bytes(lb)
    return body + bytes(0x400)


class Menus(unittest.TestCase):
    def test_decode_and_render(self):
        z = iwzone.Zone(menu_zone(), LAYOUT)
        name, menus, _notes, guesses = iwmenus.decode(z, MENUS)
        self.assertEqual((name, len(menus), len(menus[0].items)), ("ui_mp/menus.txt", 1, 1))
        self.assertEqual(guesses, {})
        text = iwmenus.render(z, MENUS, menus[0])
        for line in (
            'name "menu_lobby"',
            "rect 0 0 640 480",
            'name "partylist"',
            "rect 424 76 192 339",
            "type ITEM_TYPE_LISTBOX",
            "feeder FEEDER_PARTY_MEMBERS  // 0x12",
            "elementwidth 208",
            "elementheight 18",
            "noscrollbars",
            '"exec" "xpartyready 1";',
            "focuscolor 1 0.5 0 1",
            'text "@MENU_PLAYERS"',
        ):
            self.assertIn(line, text)

    def test_no_menu_list(self):
        with self.assertRaises(ValueError):
            iwmenus.decode(iwzone.Zone(zone_bytes()[0], LAYOUT), MENUS)

    def test_target_text_is_escaped(self):
        data = menu_zone().replace(b"menu_lobby", b"menu\x1b[2J")
        z = iwzone.Zone(data, LAYOUT)
        _, menus, _, _ = iwmenus.decode(z, MENUS)
        self.assertNotIn("\x1b", iwmenus.render(z, MENUS, menus[0]))


class Commands(unittest.TestCase):
    def run_cli(self, *argv: str) -> str:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(xbox360.main(list(argv)), 0)
        return out.getvalue()

    def test_zone_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "z.ff").write_bytes(ff(zone_bytes()[0]))
            (root / "m.dat").write_bytes(menu_zone())
            cwd = ["--caller-cwd", tmp]
            self.assertIn('"images": 1', self.run_cli(*cwd, "zone", "info", "z.ff"))
            self.run_cli(*cwd, "zone", "rawfiles", "z.ff", "-o", "raw")
            self.assertEqual((root / "raw/rumble/test").read_bytes(), b"RUMBLE\\x\\1")
            self.run_cli(*cwd, "zone", "images", "z.ff", "-o", "img")
            self.assertTrue((root / "img/tex.png").read_bytes().startswith(b"\x89PNG"))
            self.run_cli(*cwd, "zone", "menus", "m.dat", "-o", "menus")
            self.assertTrue((root / "menus/00_menu_lobby.menu.txt").exists())

    def test_texture_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            block = struct.pack("<HHI", 0xF800, 0, 0)
            Path(tmp, "t.bin").write_bytes(block)
            self.run_cli(
                "--caller-cwd",
                tmp,
                "texture",
                "t.bin",
                "-o",
                "t.png",
                "--format",
                "dxt1",
                "--width",
                "4",
                "--height",
                "4",
            )
            self.assertTrue(Path(tmp, "t.png").read_bytes().startswith(b"\x89PNG"))

    def test_names_cannot_leave_the_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(xbox360._safe_path(root, "../../etc/passwd"), root / "etc" / "passwd")
            self.assertEqual(xbox360._safe_path(root, "/abs\\x.cfg"), root / "abs" / "x.cfg")


if __name__ == "__main__":
    unittest.main()
