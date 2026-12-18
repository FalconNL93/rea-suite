"""The tagged properties of an Unreal Engine 3 object: the values an export's data starts with, as
plain data for JSON, for any class, without the game's scripts.

  decode(package, export) -> dict     the object's header, its properties and where its tail starts
  read_properties(package, r, end)    one property list from a reader, to its "None"
  level_actors(package, export)       the actor list of a Level export

An object's data is, in this order: a state frame when the export has the flag RF_HasStack (every
actor: node, state node, 32-bit probe mask, 16-bit latent action, the state stack, and an offset
when there is a node); for a component its template's owner class (and the template's name when
there is an owner); the net index; then the properties; then the class's own native data, the tail.
A class (an export with no class index) has no properties here: its data is UnrealScript.

A property is a tag and a value. The tag is the property's name (the name "None" ends the list),
its type's name, the value's size in bytes and its index in a static array. Three types add to the
tag: a StructProperty the struct's name, a BoolProperty its value (one byte from version 673, four
before; the size is 0), a ByteProperty the enum's name (from 633; its value is then a name, 8
bytes, else one byte). The value is the size's bytes: an int, a float, an object index, a name, a
string, a delegate (an object and a function name), an array (a count, then the items), a struct.

The tag does not say what an array or a struct holds, so both are read by best effort:
- a struct with a known fixed layout (`STRUCTS`: Vector, Rotator, Color, ...) whose size agrees is
  read by it; else as a property list of its own when one fills the size exactly; else it stays hex;
- an array is always given as hex (`raw`). When its items read as property lists, strings, names,
  floats, object indexes or ints (by the size of one item and by what the values look like), they
  are given as `items` with the guess named in `kind`. A guess is a guess: 4-byte items that are
  all small can be ints or objects, and the reader says "object" only when every one names one.

The file does not say where the properties start (which objects are components is the class
tree's knowledge, and the classes are in other packages), so the reader tries each start a version
has, in the order above, and takes the first that reads as a full list with known type names.

A class's native tail is the game's own layout. `TAILS` holds the tails every UE3 game shares (a
Level's actor list); `LAYOUTS` is the hook for a game's own, by file and licensee version. The
first entry is version 756 with licensee 0 (Silent Hill: Downpour): a StaticMesh's tail starts with
its bounds (FBoxSphereBounds: the origin, the half size of the box, the radius of the sphere, seven
floats) and its collision body (an object index).

Checked on synthetic packages (test_ue3props.py) and on Silent Hill: Downpour (version 756).
"""

from __future__ import annotations

import math
import struct
from collections.abc import Callable
from dataclasses import dataclass, field

from rea_suite.ue3pkg import Export, Package, Reader, Ue3Error

RF_HAS_STACK = 0x0200000000000000
OBJECT_TYPES = {"ObjectProperty", "ComponentProperty", "ClassProperty", "InterfaceProperty"}
TYPES = OBJECT_TYPES | {
    "ArrayProperty", "BoolProperty", "ByteProperty", "DelegateProperty", "FloatProperty",
    "IntProperty", "MapProperty", "NameProperty", "StrProperty", "StructProperty",
}  # fmt: skip

# Structs UnrealScript declares immutable: stored as their members, without tags.
STRUCTS: dict[str, tuple[str, tuple[str, ...]]] = {
    "Vector": ("3f", ("x", "y", "z")),
    "Vector2D": ("2f", ("x", "y")),
    "Vector4": ("4f", ("x", "y", "z", "w")),
    "Rotator": ("3i", ("pitch", "yaw", "roll")),
    "Quat": ("4f", ("x", "y", "z", "w")),
    "Plane": ("4f", ("x", "y", "z", "w")),
    "LinearColor": ("4f", ("r", "g", "b", "a")),
    "IntPoint": ("2i", ("x", "y")),
    "Guid": ("4I", ("a", "b", "c", "d")),
    "TwoVectors": ("6f", ("x1", "y1", "z1", "x2", "y2", "z2")),
    "Box": ("6fB", ("min_x", "min_y", "min_z", "max_x", "max_y", "max_z", "valid")),
    "Matrix": ("16f", tuple(f"m{row}{col}" for row in range(4) for col in range(4))),
}


@dataclass
class Layout:
    """A game's own additions: structs it stores without tags, and its classes' native tails."""

    game: str
    structs: dict[str, tuple[str, tuple[str, ...]]] = field(default_factory=dict)
    tails: dict[str, Callable[[Package, Reader, int], object]] = field(default_factory=dict)


# (file version, licensee version) -> Layout; filled below, after the tails it names.
LAYOUTS: dict[tuple[int, int], Layout] = {}


def layout_of(package: Package) -> Layout:
    key = (package.summary.version, package.summary.licensee)
    return LAYOUTS.get(key, Layout("generic"))


# --- one value -----------------------------------------------------------------------------------


def object_value(package: Package, index: int) -> dict:
    try:
        return {"object": index, "path": package.path(index)}
    except Ue3Error:
        return {"object": index, "path": None}


def color(value: int) -> dict:
    """An FColor is one 32-bit value in the file's byte order: alpha in its top byte."""
    return {"r": value >> 16 & 255, "g": value >> 8 & 255, "b": value & 255, "a": value >> 24}


def struct_value(package: Package, name: str, data: bytes) -> object:
    order = package.summary.order
    if name == "Color" and len(data) == 4:
        return color(struct.unpack(order + "I", data)[0])
    fmt, members = {**STRUCTS, **layout_of(package).structs}.get(name, ("", ()))
    if fmt and struct.calcsize("<" + fmt) == len(data):
        return dict(zip(members, struct.unpack(order + fmt, data), strict=True))
    try:
        r = Reader(data, order)
        properties = read_properties(package, r, len(data))
        if r.at == len(data):
            return properties
    except (Ue3Error, RecursionError):  # structs nested deeper than Python's stack stay hex
        pass
    return {"raw": data.hex()}


def float_like(value: float) -> bool:
    """A value a game would store as a float: 0, or of an everyday size (an int or an object index
    read as a float is tiny or not a number)."""
    return value == 0 or (math.isfinite(value) and 1e-6 < abs(value) < 1e9)


def array_items(package: Package, count: int, data: bytes) -> tuple[str, list] | None:
    """The best reading of an array's items, with its name; None when no reading fits."""
    order = package.summary.order
    for kind, read_item in (("struct", _item_struct), ("string", _item_string)):
        try:
            r = Reader(data, order)
            items = [read_item(package, r) for _ in range(count)]
            if r.at == len(data):
                return kind, items
        except (Ue3Error, UnicodeDecodeError):
            pass
    size, rest = divmod(len(data), count)
    if rest:
        return None
    if size == 1:
        return "byte", list(data)
    if size == 8:
        pairs = list(struct.iter_unpack(order + "ii", data))
        if all(0 <= i < len(package.names) and 0 <= n < 1 << 20 for i, n in pairs):
            return "name", [package.name(i, n) for i, n in pairs]
    if size == 12:
        vectors = list(struct.iter_unpack(order + "3f", data))
        if all(float_like(v) for vector in vectors for v in vector):
            return "vector", [dict(zip("xyz", vector, strict=True)) for vector in vectors]
    if size == 4:
        ints = [v for (v,) in struct.iter_unpack(order + "i", data)]
        floats = [v for (v,) in struct.iter_unpack(order + "f", data)]
        if any(ints) and all(float_like(v) for v in floats):
            return "float", floats
        if any(ints) and all(-len(package.imports) <= v <= len(package.exports) for v in ints):
            return "object", [object_value(package, v) for v in ints]
        return "int", ints
    return None


def _item_struct(package: Package, r: Reader) -> list:
    return read_properties(package, r, len(r.data))


def _item_string(package: Package, r: Reader) -> str:
    text = r.string()
    if not text.isprintable():
        raise Ue3Error("no text")
    return text


def array_value(package: Package, data: bytes) -> dict:
    if len(data) < 4:
        return {"raw": data.hex()}
    count = struct.unpack_from(package.summary.order + "i", data)[0]
    value: dict = {"count": count}
    if count > 0:
        guess = array_items(package, count, data[4:])
        if guess:
            value["kind"], value["items"] = guess
        value["raw"] = data[4:].hex()
    return value


def value_of(package: Package, kind: str, data: bytes, struct_name: str = "") -> object:
    """A property's value from its bytes, by the tag's type; hex when the size is not the type's."""
    r = Reader(data, package.summary.order)
    try:
        if kind == "IntProperty" and len(data) == 4:
            return r.i32()
        if kind == "FloatProperty" and len(data) == 4:
            return r.unpack("f")[0]
        if kind in OBJECT_TYPES and len(data) == 4:
            return object_value(package, r.i32())
        if kind == "NameProperty" and len(data) == 8:
            return package.read_name(r)
        if kind == "ByteProperty" and len(data) == 1:
            return data[0]
        if kind == "ByteProperty" and len(data) == 8:
            return package.read_name(r)
        if kind == "StrProperty":
            return r.string()
        if kind == "DelegateProperty" and len(data) == 12:
            return {**object_value(package, r.i32()), "function": package.read_name(r)}
        if kind == "StructProperty":
            return struct_value(package, struct_name, data)
        if kind == "ArrayProperty":
            return array_value(package, data)
    except Ue3Error:
        pass
    return {"raw": data.hex()}


# --- the property list ---------------------------------------------------------------------------


def read_properties(package: Package, r: Reader, end: int) -> list[dict]:
    """The properties from the reader's place to the list's "None"; the reader stops after it. A tag
    with an unknown type or a size past `end` is a Ue3Error: there is no property list here."""
    version = package.summary.version
    properties: list[dict] = []
    while True:
        index, number = r.unpack("ii")
        name = package.name(index, number)
        if name == "None":
            return properties
        kind = package.read_name(r)
        if kind not in TYPES or number < 0:
            raise Ue3Error(f"property {name} at {r.at - 16:#x}: {kind} is no property type")
        size, array_index = r.unpack("ii")
        prop: dict = {"name": name, "type": kind}
        if array_index:
            prop["index"] = array_index
        struct_name = ""
        if kind == "StructProperty":
            struct_name = prop["struct"] = package.read_name(r)
        elif kind == "ByteProperty" and version >= 633:
            prop["enum"] = package.read_name(r)
        if kind == "BoolProperty":
            prop["value"] = bool(r.bytes(1)[0] if version >= 673 else r.u32())
        if size < 0 or r.at + size > end:
            raise Ue3Error(f"property {name} at {r.at:#x}: {size} bytes pass the end")
        if kind != "BoolProperty":
            prop["value"] = value_of(package, kind, r.bytes(size), struct_name)
        else:
            r.bytes(size)
        properties.append(prop)


def state_frame(r: Reader) -> dict:
    """The script state an actor is saved with (version 756's layout)."""
    node, state_node, probe_mask = r.unpack("iiI")
    latent_action = r.unpack("H")[0]
    count = r.i32()
    if not 0 <= count <= 64:
        raise Ue3Error(f"a state stack of {count}")
    stack = [dict(zip(("state", "node", "offset"), r.unpack("3i"), strict=True)) for _ in range(count)]  # fmt: skip
    frame = {"node": node, "state_node": state_node, "probe_mask": probe_mask,
             "latent_action": latent_action, "stack": stack}  # fmt: skip
    if node:
        frame["offset"] = r.i32()
    return frame


def decode(package: Package, export: Export) -> dict:
    """An export's object: its header, its properties, and the tail's place (offsets count from
    the start of the export's data). `properties` is None when no start reads as a list."""
    data = package.export_data(export)
    out: dict = {"class": package.class_name(export), "size": len(data)}
    if not export.class_index:
        return {**out, "properties": None, "note": "a class: its data is UnrealScript"}
    r = Reader(data, package.summary.order)
    if export.flags & RF_HAS_STACK:
        try:
            out["state_frame"] = state_frame(r)
        except Ue3Error:
            r.at = 0
    base = r.at
    # the net index alone; a component's owner class before it; the template's name between them
    for skip in (0, 4, 12):
        try:
            r.at = base + skip
            net_index = r.i32()
            properties = read_properties(package, r, len(data))
        except Ue3Error:
            continue
        if skip:
            out["template_owner"] = struct.unpack_from(r.order + "i", data, base)[0]
        out.update(net_index=net_index, properties=properties)
        out["tail"] = {"offset": r.at, "size": len(data) - r.at}
        tail = {**TAILS, **layout_of(package).tails}.get(out["class"])
        if tail and r.at < len(data):
            try:
                out["tail"]["value"] = tail(package, r, len(data))
            except Ue3Error as exc:
                out["tail"]["error"] = str(exc)
        return out
    return {**out, "properties": None, "note": "no property list found at the start of the data"}


def find(properties: list[dict] | None, name: str) -> object:
    """The value of the first property of that name, or None."""
    return next((p["value"] for p in properties or [] if p["name"] == name), None)


# --- native tails every game shares --------------------------------------------------------------


def level_tail(package: Package, r: Reader, end: int) -> dict:
    """A Level's tail starts with its actors: the array's owner (the level), a count, then one
    object index per actor (0 for an empty slot)."""
    owner, count = r.unpack("ii")
    if count < 0 or r.at + 4 * count > end:
        raise Ue3Error(f"an actor list of {count}")
    actors = r.unpack(f"{count}i")
    if any(not -len(package.imports) <= a <= len(package.exports) for a in actors):
        raise Ue3Error("the actor list names objects outside the tables")
    return {"owner": owner, "actors": list(actors), "rest_offset": r.at}


TAILS: dict[str, Callable[[Package, Reader, int], object]] = {"Level": level_tail}


def static_mesh_tail(package: Package, r: Reader, end: int) -> dict:
    """A StaticMesh's tail starts with its bounds in the mesh's own space, then its collision
    body. The collision tree, the vertices and the indexes after them are not read."""
    values = r.unpack("7f")
    if not all(math.isfinite(v) for v in values) or min(values[3:]) < 0:
        raise Ue3Error("no bounds at the start of the tail")
    bounds = {"origin": dict(zip("xyz", values[:3], strict=True)),
              "box_extent": dict(zip("xyz", values[3:6], strict=True)),
              "sphere_radius": values[6]}  # fmt: skip
    return {"bounds": bounds, "body_setup": object_value(package, r.i32()), "rest_offset": r.at}


LAYOUTS[(756, 0)] = Layout("Silent Hill: Downpour", tails={"StaticMesh": static_mesh_tail})


def level_actors(package: Package, export: Export) -> list[int]:
    """The export table positions of a Level's actors, in the level's order."""
    tail = decode(package, export).get("tail", {}).get("value")
    if not tail:
        raise Ue3Error(f"{export.name}: no actor list after its properties")
    return [index - 1 for index in tail["actors"] if index > 0]
