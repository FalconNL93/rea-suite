"""A Flash movie's structure (SWF, and Scaleform's GFX): the header, the tags, and the tree of placed
clips with their instance names, depths, matrices and bounds. No script is decompiled here.

  read(data) -> Movie            the header and the characters, from a plain or a compressed movie
  tree(movie) -> dict            the stage and every placed clip under it, as plain data for JSON
  as_swf(data) -> bytes          the same movie with Flash's signature (GFX to FWS, CFX to CWS)

A movie starts with a signature of three letters: FWS (plain), CWS (zlib from byte 8 on), or
Scaleform's GFX and CFX for the same two after its exporter stripped the images. Then the version
(a byte), the plain size (32 bits, little-endian), the stage as a RECT, the frame rate (8.8 fixed)
and the frame count. Then tags to the End tag: 16 bits hold the code (the top 10 bits) and the
length (the low 6; 63 means a 32-bit length follows).

Sizes in the file are in twips, 20 to a pixel. A RECT is a 5-bit field width, then x min, x max,
y min, y max. A MATRIX is an optional scale pair and an optional skew pair (16.16 fixed), then the
translation in twips; a point moves as x' = a x + c y + tx, y' = b x + d y + ty.

What the tree holds:
- DefineSprite (39) is a clip with a timeline of its own: PlaceObject2 (26) and PlaceObject3 (70)
  put a character at a depth, with a matrix and an instance name; FrameLabel (43) names a frame;
  DoAction (12) is a frame's script.
- DefineButton2 (34) has one record per state shape; the hit records give its rectangle.
- DefineEditText (37) is a text field: its rectangle, its variable and its first text.
- ExportAssets (56) gives a character its linkage name; DoInitAction (59) is the class script of
  a sprite (a Scaleform CLIK widget is a sprite with both).
- ImportAssets (57, 71) takes characters from another movie by their linkage names (a menu's
  buttons from a `components.swf`). Give that movie in `libraries` and the tree follows them.
- Scaleform's own tags have the codes 1000 and up (`GFX_TAGS`).

Bounds are in movie pixels, from the shapes: a shape, text or text field has its RECT; a button
the union of its hit records; a sprite the union of what its first frame that shows something
holds. A placed clip's bounds are these through its matrix and the matrices of the clips around
it, each as it was first placed. A script can move, hide or attach clips later: the tree is what
the file places, not what the game shows after its script ran.

The facts come from Adobe's SWF file format specification (version 19) and, for the Scaleform
tags, from the public tag lists of the readers (their codes and names). Checked on synthetic
movies (test_swf.py) and on the menus of Silent Hill: Downpour (GFX version 8).
"""

from __future__ import annotations

import struct
import zlib
from collections import Counter
from dataclasses import dataclass, field

__all__ = ["Movie", "SwfError", "as_swf", "read", "tree"]

TWIPS = 20
SIGNATURES = {b"FWS": False, b"CWS": True, b"GFX": False, b"CFX": True}
SWF_SIGNATURE = {b"GFX": b"FWS", b"CFX": b"CWS"}
MAX_PLAIN = 1 << 28
MAX_DEPTH = 32  # clips inside clips; a loop of sprites in a damaged file ends here

TAGS = {
    0: "End", 1: "ShowFrame", 2: "DefineShape", 4: "PlaceObject", 5: "RemoveObject",
    6: "DefineBits", 7: "DefineButton", 8: "JPEGTables", 9: "SetBackgroundColor",
    10: "DefineFont", 11: "DefineText", 12: "DoAction", 13: "DefineFontInfo", 14: "DefineSound",
    15: "StartSound", 17: "DefineButtonSound", 18: "SoundStreamHead", 19: "SoundStreamBlock",
    20: "DefineBitsLossless", 21: "DefineBitsJPEG2", 22: "DefineShape2",
    23: "DefineButtonCxform", 24: "Protect", 26: "PlaceObject2", 28: "RemoveObject2",
    32: "DefineShape3", 33: "DefineText2", 34: "DefineButton2", 35: "DefineBitsJPEG3",
    36: "DefineBitsLossless2", 37: "DefineEditText", 39: "DefineSprite", 43: "FrameLabel",
    45: "SoundStreamHead2", 46: "DefineMorphShape", 48: "DefineFont2", 56: "ExportAssets",
    57: "ImportAssets", 58: "EnableDebugger", 59: "DoInitAction", 60: "DefineVideoStream",
    61: "VideoFrame", 62: "DefineFontInfo2", 64: "EnableDebugger2", 65: "ScriptLimits",
    66: "SetTabIndex", 69: "FileAttributes", 70: "PlaceObject3", 71: "ImportAssets2",
    73: "DefineFontAlignZones", 74: "CSMTextSettings", 75: "DefineFont3", 76: "SymbolClass",
    77: "Metadata", 78: "DefineScalingGrid", 82: "DoABC", 83: "DefineShape4",
    84: "DefineMorphShape2", 86: "DefineSceneAndFrameLabelData", 87: "DefineBinaryData",
    88: "DefineFontName", 89: "StartSound2", 90: "DefineBitsJPEG4", 91: "DefineFont4",
}  # fmt: skip
# Scaleform's exporter (gfxexport) adds these; the names are the ones its readers use.
GFX_TAGS = {
    1000: "ExporterInfo", 1001: "DefineExternalImage", 1002: "FontTextureInfo",
    1003: "DefineExternalGradient", 1004: "DefineGradientMap", 1005: "DefineCompactedFont",
    1006: "DefineExternalSound", 1007: "DefineExternalStreamSound", 1008: "DefineSubImage",
    1009: "DefineExternalImage2",
}  # fmt: skip
# A tag that defines a character whose data starts with its id, and what the tree calls it.
KINDS = {
    2: "shape", 22: "shape", 32: "shape", 83: "shape", 46: "morph", 84: "morph",
    11: "text", 33: "text", 37: "edit_text", 7: "button", 34: "button", 39: "sprite",
    6: "image", 20: "image", 21: "image", 35: "image", 36: "image", 90: "image",
    10: "font", 48: "font", 75: "font", 91: "font", 1005: "font", 14: "sound",
    60: "video", 87: "binary", 1001: "external_image", 1008: "sub_image", 1006: "external_sound",
}  # fmt: skip
WITH_BOUNDS = {2, 22, 32, 83, 46, 84, 11, 33, 37}  # the RECT follows the id
FILTER_SIZES = {0: 23, 1: 9, 2: 15, 3: 27, 6: 80}  # the filters of a fixed size
BUTTON_STATES = ("up", "over", "down", "hit")
# What a DefineButton2 script waits for, by bit of its conditions (bits 9 and up: a key code).
BUTTON_EVENTS = (
    "roll_over", "roll_out", "press", "release", "drag_out", "drag_over", "release_outside",
    "menu_drag_over", "menu_drag_out",
)  # fmt: skip
EDIT_FLAGS = {
    "word_wrap": 0x40, "multiline": 0x20, "password": 0x10, "read_only": 0x08,
    "no_select": 0x1000, "border": 0x0800, "html": 0x0200,
}  # fmt: skip
IDENTITY = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)

Matrix = tuple[float, float, float, float, float, float]  # a, b, c, d, tx, ty (tx, ty in twips)
Rect = tuple[float, float, float, float]  # x min, y min, x max, y max, in twips


class SwfError(ValueError):
    pass


def tag_name(code: int) -> str:
    return TAGS.get(code) or GFX_TAGS.get(code) or f"Tag{code}"


class Reader:
    """A cursor over a movie's bytes: little-endian fields, bit fields, strings. A byte field
    starts on the next whole byte. Reading past the end is a SwfError."""

    def __init__(self, data: bytes, at: int = 0, end: int | None = None):
        self.data, self.at, self.bit = data, at, 0
        self.end = len(data) if end is None else end

    def align(self) -> None:
        if self.bit:
            self.at, self.bit = self.at + 1, 0

    def unpack(self, fmt: str) -> tuple:
        self.align()
        size = struct.calcsize(fmt)
        if self.at + size > self.end:
            raise SwfError(f"the data ends inside a field at {self.at:#x}")
        self.at += size
        return struct.unpack_from("<" + fmt, self.data, self.at - size)

    def u8(self) -> int:
        return self.unpack("B")[0]

    def u16(self) -> int:
        return self.unpack("H")[0]

    def u32(self) -> int:
        return self.unpack("I")[0]

    def bytes(self, size: int) -> bytes:
        self.align()
        if size < 0 or self.at + size > self.end:
            raise SwfError(f"{size} bytes at {self.at:#x} pass the end of the data")
        self.at += size
        return self.data[self.at - size : self.at]

    def string(self) -> str:
        """Text to its NUL (UTF-8 from version 6 on; older text reads the same when ASCII)."""
        self.align()
        stop = self.data.find(b"\0", self.at, self.end)
        if stop < 0:
            raise SwfError(f"a string at {self.at:#x} has no end")
        text = self.data[self.at : stop].decode("utf-8", "replace")
        self.at = stop + 1
        return text

    def counted(self) -> str:
        """Scaleform's own strings: a length byte, then the characters."""
        return self.bytes(self.u8()).decode("utf-8", "replace")

    def bits(self, count: int, signed: bool = False) -> int:
        if count == 0:
            return 0
        start = self.at * 8 + self.bit
        stop = start + count
        if stop > self.end * 8:
            raise SwfError(f"the data ends inside a bit field at {self.at:#x}")
        chunk = int.from_bytes(self.data[start // 8 : (stop + 7) // 8], "big")
        value = chunk >> (-stop % 8) & ((1 << count) - 1)
        self.at, self.bit = divmod(stop, 8)
        return value - (1 << count) if signed and value >> (count - 1) else value

    def rect(self) -> Rect:
        self.align()
        size = self.bits(5)
        x_min, x_max, y_min, y_max = (self.bits(size, True) for _ in range(4))
        self.align()
        return (x_min, y_min, x_max, y_max)

    def matrix(self) -> Matrix:
        self.align()
        a = d = 1.0
        b = c = 0.0
        if self.bits(1):
            size = self.bits(5)
            a, d = self.bits(size, True) / 65536, self.bits(size, True) / 65536
        if self.bits(1):
            size = self.bits(5)
            b, c = self.bits(size, True) / 65536, self.bits(size, True) / 65536
        size = self.bits(5)
        tx, ty = self.bits(size, True), self.bits(size, True)
        self.align()
        return (a, b, c, d, float(tx), float(ty))

    def color_transform(self, alpha: bool) -> None:
        self.align()
        has_add, has_multiply = self.bits(1), self.bits(1)
        size = self.bits(4)
        self.bits(size * (4 if alpha else 3) * (has_add + has_multiply))
        self.align()

    def filters(self) -> None:
        for _ in range(self.u8()):
            kind = self.u8()
            if kind in FILTER_SIZES:
                self.bytes(FILTER_SIZES[kind])
            elif kind in (4, 7):  # gradient glow, gradient bevel: colors, ratios, the rest
                self.bytes(self.u8() * 5 + 19)
            elif kind == 5:  # convolution: its matrix is columns by rows floats
                columns, rows = self.u8(), self.u8()
                self.bytes(8 + 4 * columns * rows + 5)
            else:
                raise SwfError(f"filter {kind} at {self.at - 1:#x} is not known")


# --- geometry ------------------------------------------------------------------------------------


def concat(outer: Matrix, inner: Matrix) -> Matrix:
    """The matrix that applies `inner` and then `outer`."""
    a, b, c, d, tx, ty = inner
    oa, ob, oc, od, otx, oty = outer
    return (oa * a + oc * b, ob * a + od * b, oa * c + oc * d, ob * c + od * d,
            oa * tx + oc * ty + otx, ob * tx + od * ty + oty)  # fmt: skip


def through(matrix: Matrix, rect: Rect) -> Rect:
    """The box around a rectangle after the matrix."""
    a, b, c, d, tx, ty = matrix
    xs = [a * x + c * y + tx for x in rect[0::2] for y in rect[1::2]]
    ys = [b * x + d * y + ty for x in rect[0::2] for y in rect[1::2]]
    return (min(xs), min(ys), max(xs), max(ys))


def union(rects: list[Rect]) -> Rect | None:
    if not rects:
        return None
    return (min(r[0] for r in rects), min(r[1] for r in rects),
            max(r[2] for r in rects), max(r[3] for r in rects))  # fmt: skip


def pixels(rect: Rect | None) -> dict | None:
    if rect is None:
        return None
    x_min, y_min, x_max, y_max = (round(v / TWIPS, 2) for v in rect)
    return {"x": x_min, "y": y_min, "width": round(x_max - x_min, 2), "height": round(y_max - y_min, 2)}  # fmt: skip


def matrix_data(m: Matrix) -> dict:
    a, b, c, d, tx, ty = m
    return {"a": round(a, 5), "b": round(b, 5), "c": round(c, 5), "d": round(d, 5),
            "x": round(tx / TWIPS, 2), "y": round(ty / TWIPS, 2)}  # fmt: skip


# --- the movie -----------------------------------------------------------------------------------


@dataclass
class Placement:
    """One PlaceObject that puts a character on a timeline."""

    frame: int  # counted from 1
    depth: int
    character: int
    matrix: Matrix
    name: str = ""
    class_name: str = ""
    clip_depth: int = 0
    clip_actions: bool = False
    moves: int = 0  # later PlaceObjects that move it
    last: Matrix | None = None  # where the last move left it


@dataclass
class Timeline:
    frames: int = 0
    labels: list[tuple[int, str]] = field(default_factory=list)
    actions: list[int] = field(default_factory=list)  # the frames with a DoAction
    placements: list[Placement] = field(default_factory=list)
    shown: list[tuple[int, Matrix]] = field(default_factory=list)  # the first frame that shows any


@dataclass
class Character:
    id: int
    kind: str
    tag: int
    bounds: Rect | None = None
    timeline: Timeline | None = None  # a sprite
    info: dict = field(default_factory=dict)


@dataclass
class Movie:
    signature: str
    version: int
    size: int  # the plain size the header gives
    compressed: bool
    stage: Rect
    frame_rate: float
    frame_count: int
    root: Timeline = field(default_factory=Timeline)
    characters: dict[int, Character] = field(default_factory=dict)
    tags: Counter = field(default_factory=Counter)
    exports: dict[int, str] = field(default_factory=dict)
    imports: list[dict] = field(default_factory=list)
    init_actions: set[int] = field(default_factory=set)
    exporter: dict | None = None
    notes: list[str] = field(default_factory=list)
    libraries: dict[str, Movie] = field(default_factory=dict)  # by `library_key` of an import's URL


def plain(data: bytes) -> bytes:
    """The movie with its body unpacked: the header's 8 bytes, then the plain rest."""
    signature = bytes(data[:3])
    if signature not in SIGNATURES:
        raise SwfError("no Flash movie: the file does not start with FWS, CWS, GFX or CFX")
    if len(data) < 8:
        raise SwfError("the movie ends inside its header")
    if not SIGNATURES[signature]:
        return bytes(data)
    size = struct.unpack_from("<I", data, 4)[0]
    if size > MAX_PLAIN:
        raise SwfError(f"a movie of {size} bytes: more than this reader unpacks")
    try:
        body = zlib.decompressobj().decompress(bytes(data[8:]), max(size - 8, 0))
    except zlib.error as exc:
        raise SwfError(f"the compressed movie does not unpack: {exc}") from exc
    return bytes(data[:8]) + body


def as_swf(data: bytes) -> bytes:
    """The movie as Flash tools open it: Scaleform's signature swapped for Flash's. The bytes
    after it stay as they are (the Scaleform tags too: a Flash tool skips an unknown tag)."""
    signature = bytes(data[:3])
    if signature not in SIGNATURES:
        raise SwfError("no Flash movie: the file does not start with FWS, CWS, GFX or CFX")
    return SWF_SIGNATURE.get(signature, signature) + bytes(data[3:])


def read(data: bytes) -> Movie:
    body = plain(data)
    r = Reader(body, 8)
    stage = r.rect()
    rate, frame_count = r.unpack("HH")
    movie = Movie(bytes(data[:3]).decode(), body[3], struct.unpack_from("<I", body, 4)[0],
                  SIGNATURES[bytes(data[:3])], stage, rate / 256, frame_count)  # fmt: skip
    movie.root = read_timeline(movie, r, 0)
    for character in movie.characters.values():
        if character.id in movie.exports:
            character.info["export"] = movie.exports[character.id]
        if character.id in movie.init_actions:
            character.info["init_action"] = True
    return movie


def read_timeline(movie: Movie, r: Reader, level: int) -> Timeline:
    """The tags from the reader's place to an End tag: the definitions go to the movie, the
    placements, labels and scripts to the timeline. A tag that does not read is a note."""
    timeline = Timeline()
    display: dict[int, tuple[int, Matrix]] = {}
    placed: dict[int, Placement] = {}
    while r.at < r.end:
        head = r.u16()
        code, length = head >> 6, head & 0x3F
        if length == 0x3F:
            length = r.u32()
        start = r.at
        if start + length > r.end:
            raise SwfError(f"the {tag_name(code)} tag at {start:#x} passes the end of the data")
        movie.tags[tag_name(code)] += 1
        t = Reader(r.data, start, start + length)
        r.at = start + length
        if code == 0:
            break
        try:
            if code == 1:
                timeline.frames += 1
                if display and not timeline.shown:
                    timeline.shown = list(display.values())
            elif code in (4, 26, 70):
                place(timeline, t, code, display, placed)
            elif code in (5, 28):
                if code == 5:
                    t.u16()
                depth = t.u16()
                display.pop(depth, None)
                placed.pop(depth, None)
            elif code == 43:
                timeline.labels.append((timeline.frames + 1, t.string()))
            elif code == 12:
                if timeline.frames + 1 not in timeline.actions:  # a frame can hold several
                    timeline.actions.append(timeline.frames + 1)
            else:
                define(movie, t, code, level)
        except SwfError as exc:
            movie.notes.append(f"{tag_name(code)} at {start:#x}: {exc}")
    if display and not timeline.shown:  # a timeline that ends without a ShowFrame
        timeline.shown = list(display.values())
    return timeline


def place(timeline: Timeline, t: Reader, code: int, display: dict, placed: dict) -> None:
    flags, flags3, class_name = 0x06, 0, ""  # PlaceObject: a character and a matrix, always
    if code == 4:
        character, depth = t.unpack("HH")
    else:
        flags = t.u8()
        flags3 = t.u8() if code == 70 else 0
        depth = t.u16()
        if flags3 & 0x08 or (flags3 & 0x10 and flags & 0x02):
            class_name = t.string()
        character = t.u16() if flags & 0x02 else None
    matrix = t.matrix() if flags & 0x04 else None
    if code != 4 and flags & 0x08:
        t.color_transform(alpha=True)
    if flags & 0x10:
        t.u16()  # the ratio of a morph
    name = t.string() if flags & 0x20 else ""
    clip_depth = t.u16() if flags & 0x40 else 0
    if character is None:  # a move of what is at this depth
        if depth in placed and matrix is not None:
            placed[depth].moves += 1
            placed[depth].last = matrix
            display[depth] = (display[depth][0], matrix)
        return
    if matrix is None:  # a new character at a depth keeps the matrix of the one before it
        matrix = display[depth][1] if depth in display and flags & 0x01 else IDENTITY
    placed[depth] = Placement(timeline.frames + 1, depth, character, matrix, name, class_name,
                              clip_depth, bool(flags & 0x80))  # fmt: skip
    display[depth] = (character, matrix)
    timeline.placements.append(placed[depth])


def define(movie: Movie, t: Reader, code: int, level: int) -> None:
    if code == 56:  # ExportAssets
        for _ in range(t.u16()):
            number = t.u16()
            movie.exports[number] = t.string()
    elif code in (57, 71):  # ImportAssets: characters that come from another movie
        url = t.string()
        if code == 71:
            t.bytes(2)
        for _ in range(t.u16()):
            character, name = t.u16(), t.string()
            movie.imports.append({"character": character, "name": name, "url": url})
            movie.characters[character] = Character(character, "import", code, info={"import": name, "url": url})  # fmt: skip
    elif code == 59:  # DoInitAction: the script that goes with a sprite
        movie.init_actions.add(t.u16())
    elif code == 1000:
        movie.exporter = exporter_info(t)
    elif code in KINDS:
        number = t.u16()
        character = Character(number, KINDS[code], code)
        movie.characters[number] = character
        if code in WITH_BOUNDS:
            character.bounds = t.rect()
        if code == 39:
            character.info["frames"] = t.u16()
            if level >= MAX_DEPTH:
                raise SwfError("sprites inside sprites, deeper than the reader follows")
            character.timeline = read_timeline(movie, t, level + 1)
        elif code == 37:
            character.info.update(edit_text(t))
        elif code in (7, 34):
            character.info.update(button(t, code))
        elif code == 1001:
            character.info.update(external_image(t))
    elif code == 1009:
        number = t.u32()
        movie.characters[number] = Character(number, "external_image", code, info=external_image(t))  # fmt: skip


def edit_text(t: Reader) -> dict:
    flags = t.u16()
    info: dict = {name: True for name, bit in EDIT_FLAGS.items() if flags & bit}
    if flags & 0x01:
        info["font"] = t.u16()
    if flags & 0x8000:
        info["font_class"] = t.string()
    if flags & 0x01:
        info["font_height"] = t.u16() / TWIPS
    if flags & 0x04:
        info["color"] = t.bytes(4).hex()
    if flags & 0x02:
        info["max_length"] = t.u16()
    if flags & 0x2000:
        t.bytes(9)  # the layout: align, margins, indent, leading
    info["variable"] = t.string()
    if flags & 0x80:
        info["text"] = t.string()
    return info


def button(t: Reader, code: int) -> dict:
    info: dict = {"records": []}
    actions_at = 0
    if code == 34:
        info["menu"] = bool(t.u8() & 1)
        offset = t.u16()  # from this field to the first condition; 0 when there is no script
        actions_at = t.at - 2 + offset if offset else 0
    while flags := t.u8():
        character, depth = t.unpack("HH")
        matrix = t.matrix()
        if code == 34:
            t.color_transform(alpha=True)
            if flags & 0x10:
                t.filters()
            if flags & 0x20:
                t.u8()
        states = [name for bit, name in enumerate(BUTTON_STATES) if flags >> bit & 1]
        info["records"].append({"states": states, "character": character, "depth": depth, "matrix": matrix})  # fmt: skip
    if code == 7:  # DefineButton: one script, run on release
        info["events"] = ["release"] if t.at < t.end - 1 else []
        return info
    events: list[str] = []
    while actions_at:
        t.at = actions_at
        size, conditions = t.unpack("HH")
        events += [e for bit, e in enumerate(BUTTON_EVENTS) if conditions >> bit & 1 and e not in events]  # fmt: skip
        if conditions >> 9 and "key" not in events:
            events.append("key")
        actions_at = actions_at + size if size else 0
    info["events"] = events
    return info


def external_image(t: Reader) -> dict:
    info = dict(zip(("format", "width", "height"), t.unpack("HHH"), strict=True))
    info["export"] = t.counted()
    info["file"] = t.counted()
    return info


def exporter_info(t: Reader) -> dict:
    """What Scaleform's exporter says about its run: its version, the image format it wrote,
    the prefix of the image files and the name of the movie."""
    version = t.u16()
    info: dict = {"version": f"{version:#06x}"}
    if version >= 0x010A:
        info["flags"] = t.u32()
    info["image_format"] = t.u16()
    info["prefix"] = t.counted()
    info["name"] = t.counted()
    return info


# --- bounds and the tree -------------------------------------------------------------------------


def library_key(url: str) -> str:
    """The name an imported movie is looked up by: its file name without the folder and the
    extension, in lower case (`components.swf` is the movie `Components`)."""
    return url.replace("\\", "/").rsplit("/", 1)[-1].rsplit(".", 1)[0].lower()


def resolve(movie: Movie, number: int) -> tuple[Movie, Character | None]:
    """The character a number names. An import (ImportAssets) is followed into the movie it
    comes from when that movie is in `libraries`; else the import itself comes back."""
    character = movie.characters.get(number)
    for _ in range(8):  # imports of imports; a loop ends here
        if character is None or character.kind != "import":
            break
        library = movie.libraries.get(library_key(character.info["url"]))
        wanted = character.info["import"]
        target = next((n for n, name in library.exports.items() if name == wanted), None) if library else None  # fmt: skip
        if library is None or target not in library.characters:
            break
        movie, character = library, library.characters[target]
    return movie, character


def bounds_of(movie: Movie, number: int, seen: tuple = ()) -> Rect | None:
    """A character's bounds in its own space, in twips; None when no shape gives them."""
    movie, character = resolve(movie, number)
    key = (id(movie), character.id if character else number)
    if character is None or key in seen or len(seen) > MAX_DEPTH:
        return None
    if character.bounds is not None:
        return character.bounds
    seen = (*seen, key)
    parts: list[tuple[int, Matrix]] = []
    if character.timeline:
        parts = character.timeline.shown
    elif character.kind == "button":
        records = character.info.get("records", [])
        hit = [r for r in records if "hit" in r["states"]]
        parts = [(r["character"], r["matrix"]) for r in hit or records]
    rects = [through(m, b) for c, m in parts if (b := bounds_of(movie, c, seen)) is not None]
    return union(rects)


def character_data(movie: Movie, character: Character) -> dict:
    out: dict = {"kind": character.kind, "tag": tag_name(character.tag)}
    bounds = bounds_of(movie, character.id)
    if bounds is not None:
        out["bounds"] = pixels(bounds)
    for key, value in character.info.items():
        if key == "records":
            out["records"] = [{**r, "matrix": matrix_data(r["matrix"])} for r in value]
        else:
            out[key] = value
    if character.timeline:
        out.update(timeline_data(character.timeline))
    return out


def timeline_data(timeline: Timeline) -> dict:
    return {"frames": timeline.frames,
            "labels": [{"frame": frame, "name": name} for frame, name in timeline.labels],
            "actions": timeline.actions}  # fmt: skip


def children(movie: Movie, timeline: Timeline, outer: Matrix, path: tuple) -> list[dict]:
    nodes = []
    for p in timeline.placements:
        placed = movie.characters.get(p.character)
        home, character = resolve(movie, p.character)
        matrix = concat(outer, p.matrix)
        node: dict = {"depth": p.depth, "character": p.character,
                      "kind": character.kind if character else "unknown"}  # fmt: skip
        if p.name:
            node["name"] = p.name
        if p.class_name:
            node["class_name"] = p.class_name
        if placed and placed.kind == "import":
            node["import"], node["from"] = placed.info["import"], placed.info["url"]
        elif character and "export" in character.info:
            node["export"] = character.info["export"]
        node["frame"] = p.frame
        node["matrix"] = matrix_data(p.matrix)
        node["position"] = {"x": round(matrix[4] / TWIPS, 2), "y": round(matrix[5] / TWIPS, 2)}
        own = bounds_of(movie, p.character)
        if own is not None:
            node["bounds"] = pixels(through(matrix, own))
        if p.moves:
            node["moves"] = p.moves
            if own is not None and p.last is not None:
                node["last_bounds"] = pixels(through(concat(outer, p.last), own))
        if p.clip_depth:
            node["clip_depth"] = p.clip_depth
        if p.clip_actions:
            node["clip_actions"] = True
        if character and character.kind == "edit_text":
            node.update({k: character.info[k] for k in ("variable", "text") if character.info.get(k)})  # fmt: skip
        if character and character.timeline:
            key = (id(home), character.id)
            node.update(timeline_data(character.timeline))
            if key in path or len(path) >= MAX_DEPTH:
                node["note"] = "a clip inside itself: not followed"
            else:
                node["children"] = children(home, character.timeline, matrix, (*path, key))
        nodes.append(node)
    return nodes


def tree(movie: Movie) -> dict:
    """The whole movie as plain data: the header, the characters by id, and the placed clips
    from the stage down. Bounds are in movie pixels."""
    stage = pixels(movie.stage) or {}
    return {
        "signature": movie.signature,
        "version": movie.version,
        "compressed": movie.compressed,
        "size": movie.size,
        "stage": {"width": stage["width"], "height": stage["height"]},
        "frame_rate": movie.frame_rate,
        "frames": movie.frame_count,
        "exporter": movie.exporter,
        "tags": dict(sorted(movie.tags.items())),
        "imports": movie.imports,
        "libraries": sorted(movie.libraries),
        "characters": {
            str(n): character_data(movie, c) for n, c in sorted(movie.characters.items())
        },
        "root": {
            **timeline_data(movie.root),
            "children": children(movie, movie.root, IDENTITY, ()),
        },
        "notes": movie.notes,
    }
