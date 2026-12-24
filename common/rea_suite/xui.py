"""XUIB (.xur), the binary form of an Xbox 360 XUI scene: the objects of a screen with their
properties, and the timelines that move them. The archive around it is xuiz.py's.

  read(data, classes) -> dict      the root object, JSON-ready

An object is {"class", its properties, "children", "frames", "tracks"}:

- frames: the named frames of its timeline, {"name", "time", "command", "target"}. The time is in
  frames. A command stops or moves the timeline when it comes to that frame.
- tracks: {"target": the Id of a child, "properties": [...], "keys": [...]}. A key is {"time",
  "interpolation", "values"}, with "ease" (in, out, scale) when the interpolation is an ease.

Layout, big-endian. The header: "XUIB", u32 version (5), u32 flags, u16 version of the tool, u32 file
size, u16 number of sections; with flag 1 ten u32 totals, the first of them the number of objects;
then (tag, u32 offset, u32 size) per section:

- STRN: strings, u16 length in characters and UTF-16. A reference counts from 1; 0 is no string.
- VECT: vectors of 3 floats. QUAT: quaternions of 4 floats. A reference is an index.
- CUST: the points of figures. A reference is an offset: u32 size, two floats (the size that the
  points are drawn in), u32 count, then per point 3 pairs of floats: the point, and the two control
  points of the cubic curve to the next point.
- DATA: the root object. An object is u16 class name, u8 flags (1 properties, 2 children,
  4 timeline), then these parts in that order.

Properties are u16 count, then one block per class level from XuiElement down to the class. A block
starts with one byte: 0 for none, else (number of values - 1) << 3 | number of mask bytes. The mask
follows, then the values from bit 0 up. A compound value (a figure's fill) is a count and one block.

The file has no names or types of properties, so CLASSES holds them. A wrong or missing class shifts
every later byte: the reader stops at the first contradiction (a mask that does not agree with its
count, a string that is not there, bytes left over) and names the class and the offset. The names
come from the texts in the dashboard's program, the types from the bytes of its scenes. `unknownN` is
a property whose type is known and whose name is not.
"""

from __future__ import annotations

import json
import struct
from dataclasses import dataclass
from pathlib import Path

from rea_suite.text import printable

MAGIC = b"XUIB"
VERSION = 5
MAX_DEPTH = 64  # deeper than any scene; stops a crafted chain of objects
_HEAD = struct.Struct(">4sIIHIH")
_SECTION = struct.Struct(">4sII")
TOTALS = 40  # flag 1: ten u32 after the header; the first is the number of objects

INTERPOLATION = {0: "linear", 1: "hold", 2: "ease"}
COMMANDS = {0: "play", 1: "stop", 2: "goto", 3: "gotoAndPlay", 4: "gotoAndStop"}
# Value types: string, float, u32, i32, color, bool, VECT and QUAT reference, CUST reference; `*` after
# one is an array with a u8 count; a name of COMPOUNDS is a compound value.
TYPES = ("str", "f32", "u32", "i32", "color", "bool", "vec", "quat", "points")

COMPOUNDS = {
    "Gradient": "Radial:bool NumStops:u32 StopColor:color* StopPos:f32*",
    "Fill": "FillType:u32 FillColor:color TextureFileName:str Gradient:Gradient Translation:vec "
    "Scale:vec Rotation:f32 WrapX:u32 WrapY:u32 unknown9:u32 BrushFlags:u32",
    "Stroke": "StrokeWidth:f32 StrokeColor:color",
}
CLASSES: dict[str, tuple[str | None, str]] = {
    "XuiElement": (
        None,
        (
            "Id:str Width:f32 Height:f32 Position:vec Scale:vec Rotation:quat Opacity:f32 Anchor:u32 "
            "Pivot:vec Show:bool BlendMode:u32 DisableTimelineRecursion:bool DesignTime:bool "
            "ColorWriteFlags:u32 ClipChildren:bool unknown15:bool unknown16:bool"
        ),
    ),
    "XuiCanvas": ("XuiElement", ""),
    "XuiGroup": ("XuiElement", ""),
    "XuiVisual": ("XuiElement", ""),
    "XuiFigure": ("XuiElement", "Stroke:Stroke Fill:Fill Closed:bool Points:points"),
    "XuiText": (
        "XuiElement",
        (
            "Text:str TextColor:color DropShadowColor:color PointSize:f32 Font:str TextStyle:u32 "
            "LineSpacingAdjust:i32"
        ),
    ),
    "XuiTextPresenter": (
        "XuiElement",
        (
            "TextColor:color DropShadowColor:color PointSize:f32 Font:str TextStyle:u32 "
            "LineSpacingAdjust:i32 DataAssociation:u32"
        ),
    ),
    "XuiImage": ("XuiElement", "SizeMode:u32 ImagePath:str BrushFlags:u32 unknown3:str"),
    "XuiImagePresenter": ("XuiElement", "SizeMode:u32 DataAssociation:u32 BrushFlags:u32"),
    "XuiNineGrid": (
        "XuiElement",
        (
            "TextureFileName:str LeftOffset:u32 TopOffset:u32 RightOffset:u32 BottomOffset:u32 "
            "unknown5:bool BrushFlags:u32"
        ),
    ),
    "XuiSound": ("XuiElement", "State:u32 unknown1:bool unknown2:bool Volume:f32"),
    "XuiSoundXAudio": ("XuiSound", "File:str"),
    "XuiVideo": ("XuiElement", "unknown0:u32 unknown1:u32 unknown2:bool unknown3:bool"),
    "XuiShader": (
        "XuiElement",
        (
            "unknown0:str unknown1:str unknown2:str unknown3:u32 unknown4:u32 unknown5:u32 "
            "unknown6:u32 unknown7:u32 unknown8:bool unknown9:u32 unknown10:u32 "
            "unknown11:u32 unknown12:u32 unknown13:u32 unknown14:u32"
        ),
    ),
    "XuiTextureSurface": ("XuiGroup", ""),
    "XuiHtmlElement": ("XuiElement", "Text:str"),
    "XuiHtmlPresenter": ("XuiElement", "unknown0:u32"),
    "XuiVariable": (
        "XuiElement",
        "Name:str Vector:vec Float:f32 unknown3:u32 unknown4:u32 unknown5:str",
    ),
    "XuiControl": (
        "XuiElement",
        (
            "ClassOverride:str Visual:str Enabled:bool UnfocusedInput:bool NavLeft:str NavRight:str "
            "NavUp:str NavDown:str NavTabForward:str NavTabBackward:str Text:str ImagePath:str "
            "unknown12:str unknown13:bool unknown14:u32"
        ),
    ),
    "XuiButton": ("XuiControl", "PressKey:u32"),
    "XuiNavButton": (
        "XuiButton",
        "PressPath:str StayVisible:bool SrcTransIndex:u32 DestTransIndex:u32",
    ),
    "XuiBackButton": ("XuiButton", ""),
    "XuiListItem": (
        "XuiButton",
        "Layout:u32 Checkable:bool SelectedSize:vec unknown3:bool InterItemSpacing:f32",
    ),
    "XuiLabel": ("XuiControl", ""),
    "XuiCheckbox": ("XuiControl", ""),
    "XuiRadioButton": ("XuiControl", ""),
    "XuiRadioGroup": ("XuiControl", ""),
    "XuiCaret": ("XuiControl", ""),
    "XuiAvatar": ("XuiControl", "unknown0:bool unknown1:bool"),
    "XuiGamerCard": ("XuiControl", "unknown0:str unknown1:bool"),
    "XuiList": ("XuiControl", "Wrap:bool Layout:u32"),
    "XuiCommonList": ("XuiList", "ItemsText:str ItemsImage:str unknown2:str"),
    "XuiEdit": (
        "XuiControl",
        (
            "TextLimit:u32 AllowedChars:str PasswordChar:u32 ReadOnly:bool Multiline:bool "
            "SmoothScroll:bool"
        ),
    ),
    "XuiScrollEnd": ("XuiControl", "Direction:u32"),
    "XuiScrollBar": ("XuiControl", "MinThumbSize:f32"),
    "XuiSlider": (
        "XuiControl",
        "RangeMin:i32 RangeMax:i32 Value:i32 Step:i32 Vertical:bool AccelInc:i32 AccelTime:i32",
    ),
    "XuiProgressBar": ("XuiControl", "RangeMin:i32 RangeMax:i32 Value:i32"),
    "XuiScene": (
        "XuiControl",
        (
            "DefaultFocus:str TransFrom:str TransTo:str TransBackFrom:str TransBackTo:str "
            "InterruptTransitions:u32 IgnorePresses:bool"
        ),
    ),
    "XuiMessageBox": ("XuiScene", ""),
    "XuiPerspectiveScene": ("XuiScene", "Perspective:f32"),
    "XuiTabScene": (
        "XuiScene",
        "TabCount:u32 unknown1:bool unknown2:bool unknown3:bool unknown4:bool DefaultTab:u32",
    ),
    # The dashboard's own classes.
    "AuraControl": ("XuiElement", "unknown0:u32 unknown1:bool unknown2:bool"),
    "DashScene": ("XuiScene", "unknown0:str unknown1:str unknown2:str"),
    "DashVideo": ("XuiElement", ""),
    "HUDScene": ("XuiScene", "unknown0:u32"),
    "LegacyControl": ("XuiControl", ""),
    "LiveVisionControl": ("XuiControl", ""),
    "MediaScene": ("DashScene", ""),
    "MobyRootScene": ("XuiPerspectiveScene", ""),
    "RomeRootScene": ("XuiPerspectiveScene", ""),
    "ScriptData": ("XuiElement", ""),
    "ScriptImage": ("XuiControl", ""),
    "ScriptList": ("XuiList", ""),
    "ScriptScene": ("XuiScene", "unknown0:str"),
    "VideoData": ("XuiButton", ""),
    "XuiBOTDOfflineContainer": ("XuiScene", "unknown0:u32 unknown1:str"),
    "XuiBOTDOfflineScene": ("XuiScene", "unknown0:str"),
}
FLOATS = {"vec": ("VECT", 3), "quat": ("QUAT", 4)}


@dataclass(frozen=True)
class Property:
    name: str
    type: str


Levels = list[list[Property]]


def _properties(text: str, owner: str) -> list[Property]:
    found = []
    for item in text.split():
        name, _, kind = item.partition(":")
        if kind.removesuffix("*") not in TYPES and kind not in COMPOUNDS:
            raise ValueError(f"class table: {printable(owner)}.{printable(name)} has no known type")
        found.append(Property(name, kind))
    return found


class Classes:
    """The class levels a scene is read with: CLASSES, and a title's own on top."""

    def __init__(self, extra: dict[str, tuple[str | None, str]] | None = None) -> None:
        self._table = {**CLASSES, **(extra or {})}
        self._levels: dict[str, Levels] = {}

    @staticmethod
    def load(path: Path) -> Classes:
        """A JSON file: {"MyScene": ["XuiScene", "Name:str unknown1:bool"], ...}."""
        found = json.loads(path.read_text())
        if not isinstance(found, dict):  # the file is wrong, not a caller
            raise ValueError(  # noqa: TRY004
                "class file: want an object of class name to [parent, properties]"
            )
        extra = {}
        for name, item in found.items():
            if not (isinstance(item, list) and [type(x) for x in item] == [str, str]):
                raise ValueError(f"class file: {printable(name)} is not [parent, properties]")
            extra[name] = (item[0], item[1])
        return Classes(extra)

    def levels(self, name: str) -> Levels | None:
        """The properties per level, XuiElement first; None for a class that is not in the table."""
        if name in self._levels:
            return self._levels[name]
        chain: list[str] = []
        at: str | None = name
        while at is not None:
            if at in chain:
                raise ValueError(f"class table: {printable(name)} is its own parent")
            if at not in self._table:
                return None
            chain.append(at)
            at = self._table[at][0]
        found = [_properties(self._table[c][1], c) for c in reversed(chain)]
        self._levels[name] = found
        return found


_COMPOUND = {name: _properties(text, name) for name, text in COMPOUNDS.items()}


class _Reader:
    def __init__(self, data: bytes, classes: Classes) -> None:
        if data[:4] != MAGIC:
            raise ValueError("no XUIB scene (its first bytes are not XUIB)")
        if len(data) < _HEAD.size:
            raise ValueError("the XUIB header is cut off")
        _, version, flags, _, size, count = _HEAD.unpack_from(data)
        if version != VERSION:
            raise ValueError(f"XUIB version {version}; the reader knows version {VERSION}")
        if size != len(data):
            raise ValueError(f"the XUIB header says {size} bytes and the file has {len(data)}")
        table = _HEAD.size + (TOTALS if flags & 1 else 0)
        if table + count * _SECTION.size > len(data):
            raise ValueError("the XUIB section table is cut off")
        self.objects = 0
        self.total = struct.unpack_from(">I", data, _HEAD.size)[0] if flags & 1 else None
        self.data = data
        self.classes = classes
        self.where = "the scene"
        self.sections: dict[str, tuple[int, int]] = {}
        for n in range(count):
            tag, at, length = _SECTION.unpack_from(data, table + n * _SECTION.size)
            if at + length > len(data):
                raise ValueError(f"section {printable(tag.decode('latin-1'))} is outside the file")
            self.sections[tag.decode("latin-1")] = (at, length)
        if "DATA" not in self.sections:
            raise ValueError("the scene has no DATA section")
        self.strings = self._strings()
        self.at, length = self.sections["DATA"]
        self.end = self.at + length

    def _strings(self) -> list[str]:
        at, length = self.sections.get("STRN", (0, 0))
        end = at + length
        found = [""]
        while at + 2 <= end:
            size = 2 * struct.unpack_from(">H", self.data, at)[0]
            at += 2
            if at + size > end:
                raise ValueError("a string is cut off")
            found.append(self.data[at : at + size].decode("utf-16-be", "replace"))
            at += size
        return found

    def fail(self, what: str) -> ValueError:
        return ValueError(f"{printable(self.where)} at 0x{self.at:x}: {what}")

    def number(self, code: str):
        size = struct.calcsize(">" + code)
        if self.at + size > self.end:
            raise self.fail("the data ends here")
        value = struct.unpack_from(">" + code, self.data, self.at)[0]
        self.at += size
        return value

    def string(self) -> str:
        index = self.number("H")
        if index >= len(self.strings):
            raise self.fail(f"string {index} of {len(self.strings) - 1}")
        return self.strings[index]

    def floats(self, kind: str) -> list[float]:
        tag, count = FLOATS[kind]
        index = self.number("I")
        at, length = self.sections.get(tag, (0, 0))
        if (index + 1) * count * 4 > length:
            raise self.fail(f"{tag} {index} is outside its section")
        return list(struct.unpack_from(f">{count}f", self.data, at + index * count * 4))

    def points(self) -> dict:
        offset = self.number("I")
        start, length = self.sections.get("CUST", (0, 0))
        if offset + 16 > length:
            raise self.fail(f"figure points {offset} are outside their section")
        size, width, height, count = struct.unpack_from(">IffI", self.data, start + offset)
        if size != 12 + count * 24 or offset + 4 + size > length:
            raise self.fail(f"figure points {offset}: {count} points do not fit in {size} bytes")
        values = struct.unpack_from(f">{count * 6}f", self.data, start + offset + 16)
        return {
            "width": width,
            "height": height,
            "points": [list(values[n : n + 6]) for n in range(0, len(values), 6)],
        }

    def value(self, kind: str):
        if kind in _COMPOUND:
            count = self.number("H")
            found: dict = {}
            if self.block(_COMPOUND[kind], found) != count:
                raise self.fail(f"{kind} does not have the {count} values it says")
            return found
        if kind.endswith("*"):
            return [self.value(kind[:-1]) for _ in range(self.number("B"))]
        if kind == "str":
            return self.string()
        if kind == "color":
            return f"#{self.number('I'):08x}"
        if kind == "bool":
            found_bool = self.number("B")
            if found_bool > 1:
                raise self.fail(f"a bool with the value {found_bool}")
            return bool(found_bool)
        if kind == "points":
            return self.points()
        if kind in FLOATS:
            return self.floats(kind)
        return self.number({"f32": "f", "u32": "I", "i32": "i"}[kind])

    def block(self, properties: list[Property], into: dict) -> int:
        """One class level's values; returns how many the file counts (each element of an array)."""
        head = self.number("B")
        if head == 0:
            return 0
        mask = 0
        for _ in range(head & 7):
            mask = mask << 8 | self.number("B")
        if mask.bit_count() != (head >> 3) + 1:
            raise self.fail(f"mask 0x{mask:x} does not have {(head >> 3) + 1} values")
        count = 0
        for n in range(mask.bit_length()):
            if not mask >> n & 1:
                continue
            if n >= len(properties):
                raise self.fail(f"property {n} is not in the class table")
            found = self.value(properties[n].type)
            into[properties[n].name] = found
            count += len(found) if properties[n].type.endswith("*") else 1
        return count

    def object(self, depth: int = 0) -> dict:
        if depth > MAX_DEPTH:
            raise self.fail(f"objects are more than {MAX_DEPTH} deep")
        self.objects += 1
        name = self.string()
        levels = self.classes.levels(name)
        self.where = name
        if levels is None:
            raise self.fail("the class is not in the class table")
        flags = self.number("B")
        if flags & ~7:
            raise self.fail(f"flags 0x{flags:x}")
        found: dict = {"class": name}
        if flags & 1:
            count = self.number("H")
            if sum([self.block(level, found) for level in levels]) != count:
                raise self.fail(f"the object does not have the {count} values it says")
        if flags & 2:
            found["children"] = [self.object(depth + 1) for _ in range(self.number("I"))]
        if flags & 4:
            self.where = f"timeline of {found.get('Id') or name}"
            self.timeline(found, bool(flags & 2))
        return found

    def timeline(self, owner: dict, children: bool) -> None:
        owner["frames"] = [self.frame() for _ in range(self.number("I"))]
        if not children:  # a timeline with no child to move ends after its named frames
            return
        targets: dict[str, str] = {}
        waiting = list(reversed(owner["children"]))
        while waiting:
            child = waiting.pop()
            targets.setdefault(child.get("Id", ""), child["class"])
            waiting.extend(reversed(child.get("children", [])))
        owner["tracks"] = [self.track(targets) for _ in range(self.number("I"))]

    def frame(self) -> dict:
        found = {"name": self.string(), "time": self.number("I")}
        command = self.number("B")
        if command not in COMMANDS:
            raise self.fail(f"frame command {command}")
        found["command"] = COMMANDS[command]
        target = self.string()
        if target:
            found["target"] = target
        return found

    def track(self, targets: dict[str, str]) -> dict:
        target = self.string()
        if target not in targets:
            raise self.fail(f"no child has the Id {printable(target)}")
        levels = self.classes.levels(targets[target])
        assert levels is not None  # the child was read with it
        moved = [self.path(levels) for _ in range(self.number("I"))]
        keys = [self.key([p.type for p in moved]) for _ in range(self.number("I"))]
        return {"target": target, "properties": [p.name for p in moved], "keys": keys}

    def path(self, levels: Levels) -> Property:
        """The property a track moves: u8 depth (bit 7: an array element), u8 class level counted
        from the class up, one u8 per depth, and the u32 index of the array element."""
        depth = self.number("B")
        level = self.number("B")
        if level >= len(levels):
            raise self.fail(f"class level {level} of {len(levels)}")
        properties: list[Property] | None = levels[len(levels) - 1 - level]
        names = []
        kind = ""
        for _ in range(depth & 0x7F):
            n = self.number("B")
            if properties is None or n >= len(properties):
                raise self.fail(f"a track moves property {n}, which is not in the class table")
            names.append(properties[n].name)
            kind = properties[n].type
            properties = _COMPOUND.get(kind)
        if not names:
            raise self.fail("a track moves no property")
        name = ".".join(names)
        if depth & 0x80:
            if not kind.endswith("*"):
                raise self.fail(f"{name} is no array")
            return Property(f"{name}[{self.number('I')}]", kind[:-1])
        return Property(name, kind)

    def key(self, kinds: list[str]) -> dict:
        found: dict = {"time": self.number("I")}
        interpolation = self.number("B")
        ease = [self.number("b") for _ in range(3)]
        if interpolation not in INTERPOLATION:
            raise self.fail(f"interpolation {interpolation}")
        found["interpolation"] = INTERPOLATION[interpolation]
        if interpolation == 2:
            found["ease"] = ease
        found["values"] = [self.value(k) for k in kinds]
        return found


def read(data: bytes, classes: Classes | None = None) -> dict:
    """The scene's root object. ValueError names the class and offset where the file or the class
    table is wrong."""
    reader = _Reader(data, classes or Classes())
    root = reader.object()
    if reader.at != reader.end:
        raise reader.fail(f"{reader.end - reader.at} bytes are left after the last object")
    if reader.total not in (None, reader.objects):
        raise reader.fail(f"{reader.objects} objects read, and the header says {reader.total}")
    return root
