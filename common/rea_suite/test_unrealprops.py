"""unrealprops on synthetic objects built here (the layout unrealprops.py describes): every tag
kind, the struct and array readings, the three places a property list starts, a Level's actor
list, and the same for the tags of Unreal Engine 1 and 2 (an info byte, compact indexes)."""

from __future__ import annotations

import unittest

from rea_suite import unrealpkg, unrealprops
from rea_suite.test_unrealpkg import Builder, CompactBuilder
from rea_suite.unrealpkg import RF_HAS_STACK


class Tags:
    """Property tags for a Builder's package."""

    def __init__(self, b: Builder):
        self.b = b

    def tag(self, name: str, kind: str, value: bytes, extra: bytes = b"", index: int = 0,
            size: int | None = None) -> bytes:  # fmt: skip
        b = self.b
        size = len(value) if size is None else size
        return b.name(name) + b.name(kind) + b.pack("ii", size, index) + extra + value

    def int(self, name: str, value: int, index: int = 0) -> bytes:
        return self.tag(name, "IntProperty", self.b.pack("i", value), index=index)

    def float(self, name: str, value: float) -> bytes:
        return self.tag(name, "FloatProperty", self.b.pack("f", value))

    def object(self, name: str, index: int) -> bytes:
        return self.tag(name, "ObjectProperty", self.b.pack("i", index))

    def bool(self, name: str, value: bool) -> bytes:
        stored = bytes([value]) if self.b.version >= 673 else self.b.pack("I", value)
        return self.tag(name, "BoolProperty", stored, size=0)

    def enum(self, name: str, enum: str, value: str) -> bytes:
        if self.b.version < 633:
            return self.tag(name, "ByteProperty", bytes([3]))
        return self.tag(name, "ByteProperty", self.b.name(value), extra=self.b.name(enum))

    def struct(self, name: str, struct_name: str, value: bytes) -> bytes:
        return self.tag(name, "StructProperty", value, extra=self.b.name(struct_name))

    def array(self, name: str, count: int, items: bytes) -> bytes:
        return self.tag(name, "ArrayProperty", self.b.pack("i", count) + items)

    def end(self) -> bytes:
        return self.b.name("None")


OLD_TYPE_NUMBERS = {name: number for number, name in unrealprops.OLD_TYPES.items()}


class CompactTags:
    """Property tags of Unreal Engine 1 and 2 for a CompactBuilder's package."""

    def __init__(self, b: CompactBuilder):
        self.b = b

    def size(self, size: int) -> tuple[int, bytes]:
        """The size code for the info byte, and the bytes that hold a size with no code."""
        codes = {1: 0, 2: 1, 4: 2, 12: 3, 16: 4}
        if size in codes:
            return codes[size], b""
        if size < 256:
            return 5, bytes([size])
        return (6, self.b.pack("H", size)) if size < 65536 else (7, self.b.pack("i", size))

    def tag(self, name: str, kind: str, value: bytes, index: bytes = b"", flag: bool = False,
            struct_name: str = "") -> bytes:  # fmt: skip
        code, size = self.size(len(value))
        info = OLD_TYPE_NUMBERS[kind] | code << 4 | (0x80 if index or flag else 0)
        extra = self.b.name(struct_name) if struct_name else b""
        return self.b.name(name) + bytes([info]) + extra + size + index + value

    def int(self, name: str, value: int, index: bytes = b"") -> bytes:
        return self.tag(name, "IntProperty", self.b.pack("i", value), index)

    def float(self, name: str, value: float) -> bytes:
        return self.tag(name, "FloatProperty", self.b.pack("f", value))

    def object(self, name: str, index: int) -> bytes:
        return self.tag(name, "ObjectProperty", self.b.index(index))

    def bool(self, name: str, value: bool) -> bytes:
        return self.tag(name, "BoolProperty", b"", flag=value)

    def struct(self, name: str, struct_name: str, value: bytes) -> bytes:
        return self.tag(name, "StructProperty", value, struct_name=struct_name)

    def array(self, name: str, count: int, items: bytes) -> bytes:
        return self.tag(name, "ArrayProperty", self.b.index(count) + items)

    def end(self) -> bytes:
        return self.b.name("None")


def compact_actor(version: int = 128, order: str = "<") -> tuple[unrealpkg.Package, dict]:
    b = CompactBuilder(version, order=order)
    t = CompactTags(b)
    actor_class = b.add_import("Core", "Class", -2, "Mover")
    b.add_import("Core", "Package", 0, "Engine")
    properties = (
        t.object("Brush", 2)
        + t.object("Skin", -1)
        + t.struct("Location", "Vector", b.pack("3f", 360.5, -508.25, 317.0))
        + t.struct("Rotation", "Rotator", b.pack("3i", 0, 19744, -16384))
        + t.float("DrawScale", 0.5)
        + t.bool("bHidden", True)
        + t.bool("bNoDelete", False)
        + t.tag("Tag", "NameProperty", b.name("Door"))
        + t.tag("Caption", "StrProperty", b.string("Menü"))
        + t.tag("Long", "StrProperty", b.string("x" * 300))
        + t.tag("Physics", "ByteProperty", bytes([8]))
        + t.int("Slots", 7)
        + t.int("Slots", -9, index=bytes([2]))
        + t.int("Slots", 11, index=bytes([0x81, 0x2C]))
        + t.int("Slots", 12, index=bytes([0xC0, 0x01, 0x00, 0x05]))
        + t.struct("Tint", "Color", bytes([0x11, 0x22, 0x33, 0x80]))
        + t.struct("Region", "PointRegion", bytes([3, 0, 0, 0, 9, 1]))
        + t.struct("Pair", "GamePair", t.int("Count", 4) + t.end())
        + t.tag("Seven", "StringProperty", b.index(1) + b.name("Finished"))
        + t.tag("OldLocation", "VectorProperty", b.pack("3f", 1.0, 2.0, 3.0))
        + t.tag("OldRotation", "RotatorProperty", b.pack("3i", 1, 2, 3))
        + t.array("Attached", 3, b.index(2) + b.index(-1) + b.index(0))
        + t.array("Times", 3, b.pack("3f", 0.0, 1.5, 4.0))
        + t.array("Lines", 2, b.string("one") + b.string("two"))
        + t.array("Path", 2, b.pack("6f", 1.0, 2.0, 3.0, -4.0, 5.0, 0.0))
        + t.array("Mask", 3, bytes([1, 0, 255]))
        + t.array("Zeros", 3, bytes(3))
        + t.array("Big", 70000, bytes(70000))
        + t.tag("Lookup", "MapProperty", bytes(5))
        + t.end()
    )
    frame = b.index(-1) + b.index(-1) + b.pack("Qi", 0x30000008, 0x33) + b.index(300)
    b.export(actor_class, 0, "Mover0", frame + properties + b"TAIL", unrealpkg.RF_HAS_STACK_32)
    b.export(-1, 1, "Brush", t.float("Scale", 2.0) + t.end())
    package = unrealpkg.read(b.plain())
    return package, unrealprops.decode(package, package.exports[0])


def by_name(properties: list[dict]) -> dict:
    return {p["name"] + (f"[{p['index']}]" if "index" in p else ""): p for p in properties}


def actor_package(order: str = ">", version: int = 756) -> tuple[unrealpkg.Package, dict]:
    b = Builder(order, version)
    t = Tags(b)
    actor_class = b.add_import("Core", "Class", -2, "InterpActor")
    b.add_import("Core", "Package", 0, "Engine")
    point = (
        t.float("InVal", 2.0)
        + t.struct("OutVal", "Vector", b.pack("3f", 1.0, 2.0, 3.0))
        + t.enum("InterpMode", "EInterpCurveMode", "CIM_CurveAuto")
        + t.end()
    )
    properties = (
        t.object("StaticMeshComponent", 2)
        + t.struct("Location", "Vector", b.pack("3f", 360.5, -508.25, 317.0))
        + t.struct("Rotation", "Rotator", b.pack("3i", 0, 19744, -16384))
        + t.float("DrawScale", 0.5)
        + t.bool("bHidden", True)
        + t.bool("bNoDelete", False)
        + t.tag("Tag", "NameProperty", b.name("Door", 3))
        + t.tag("Caption", "StrProperty", b.string("Menü"))
        + t.int("Slots", 7)
        + t.int("Slots", -9, index=2)
        + t.enum("Physics", "EPhysics", "PHYS_Interpolating")
        + t.struct("Tint", "Color", b.pack("I", 0x80112233))
        + t.struct("Curve", "InterpCurveVector", t.array("Points", 2, point * 2) + t.end())
        + t.struct("Odd", "GameThing", bytes(range(7)))
        + t.tag("OnDone", "DelegateProperty", b.pack("i", 1) + b.name("Finished"))
        + t.array("Attached", 2, b.pack("ii", 2, -1))
        + t.array("Times", 3, b.pack("3f", 0.0, 1.5, 4.0))
        + t.array("Counts", 2, b.pack("ii", 0, 1 << 20))
        + t.array("Groups", 2, b.name("Door") + b.name("None"))
        + t.array("Lines", 2, b.string("one") + b.string("two"))
        + t.array("Path", 2, b.pack("6f", 1.0, 2.0, 3.0, -4.0, 5.0, 0.0))
        + t.array("Guids", 1, bytes(range(16)))
        + t.array("Mask", 3, bytes([1, 0, 255]))
        + t.array("Empty", 0, b"")
        + t.tag("Lookup", "MapProperty", bytes(5))
        + t.end()
    )
    frame = b.pack("iiIHi", -1, -1, 0x30000008, 0x33, 1) + b.pack("3i", 5, 6, 7) + b.pack("i", -1)
    b.export(actor_class, 0, "InterpActor", frame + b.pack("i", 65) + properties, RF_HAS_STACK, number=1)  # fmt: skip
    b.export(-1, 1, "Mesh", b.pack("ii", 0, 12) + t.float("Scale", 2.0) + t.end() + b"TAIL")
    package = unrealpkg.read(b.plain())
    return package, unrealprops.decode(package, package.exports[0])


class Properties(unittest.TestCase):
    def test_every_tag_kind_in_both_byte_orders(self) -> None:
        for order in "<>":
            with self.subTest(order=order):
                _, actor = actor_package(order)
                self.assertEqual((actor["class"], actor["net_index"]), ("InterpActor", 65))
                self.assertEqual(actor["state_frame"]["latent_action"], 0x33)
                self.assertEqual(actor["state_frame"]["stack"], [{"state": 5, "node": 6, "offset": 7}])  # fmt: skip
                self.assertEqual(actor["tail"], {"offset": actor["size"], "size": 0})
                p = by_name(actor["properties"])
                self.assertEqual(p["StaticMeshComponent"]["value"], {"object": 2, "path": "InterpActor_0.Mesh"})  # fmt: skip
                self.assertEqual(p["Location"]["struct"], "Vector")
                self.assertEqual(p["Location"]["value"], {"x": 360.5, "y": -508.25, "z": 317.0})
                self.assertEqual(p["Rotation"]["value"], {"pitch": 0, "yaw": 19744, "roll": -16384})
                self.assertEqual(p["DrawScale"]["value"], 0.5)
                self.assertIs(p["bHidden"]["value"], True)
                self.assertIs(p["bNoDelete"]["value"], False)
                self.assertEqual(p["Tag"]["value"], "Door_2")
                self.assertEqual(p["Caption"]["value"], "Menü")
                self.assertEqual((p["Slots"]["value"], p["Slots[2]"]["value"]), (7, -9))
                self.assertEqual((p["Physics"]["enum"], p["Physics"]["value"]), ("EPhysics", "PHYS_Interpolating"))  # fmt: skip
                self.assertEqual(p["Tint"]["value"], {"r": 0x11, "g": 0x22, "b": 0x33, "a": 0x80})
                self.assertEqual(p["OnDone"]["value"], {"object": 1, "path": "InterpActor_0", "function": "Finished"})  # fmt: skip
                self.assertEqual(p["Lookup"]["value"], {"raw": "0000000000"})
                self.assertEqual(unrealprops.find(actor["properties"], "DrawScale"), 0.5)
                self.assertIsNone(unrealprops.find(actor["properties"], "Nothing"))

    def test_structs_without_a_fixed_layout(self) -> None:
        _, actor = actor_package()
        p = by_name(actor["properties"])
        points = by_name(p["Curve"]["value"])["Points"]["value"]
        self.assertEqual((points["count"], points["kind"]), (2, "struct"))
        point = by_name(points["items"][1])
        self.assertEqual(point["InVal"]["value"], 2.0)
        self.assertEqual(point["OutVal"]["value"], {"x": 1.0, "y": 2.0, "z": 3.0})
        self.assertEqual(point["InterpMode"]["value"], "CIM_CurveAuto")
        self.assertEqual(p["Odd"]["value"], {"raw": "00010203040506"})

    def test_arrays_are_hex_and_a_named_guess(self) -> None:
        _, actor = actor_package()
        p = by_name(actor["properties"])
        arrays = {name: q["value"] for name, q in p.items() if q["type"] == "ArrayProperty"}
        read = {name: (value.get("kind"), value.get("items")) for name, value in arrays.items()}
        self.assertEqual(read["Attached"], ("object", [{"object": 2, "path": "InterpActor_0.Mesh"}, {"object": -1, "path": "Engine.InterpActor"}]))  # fmt: skip
        self.assertEqual(read["Times"], ("float", [0.0, 1.5, 4.0]))
        self.assertEqual(read["Counts"], ("int", [0, 1 << 20]))
        self.assertEqual(read["Groups"], ("name", ["Door", "None"]))
        self.assertEqual(read["Lines"], ("string", ["one", "two"]))
        self.assertEqual(read["Path"], ("vector", [{"x": 1.0, "y": 2.0, "z": 3.0}, {"x": -4.0, "y": 5.0, "z": 0.0}]))  # fmt: skip
        self.assertEqual(read["Mask"], ("byte", [1, 0, 255]))
        self.assertEqual(read["Guids"], (None, None))
        self.assertEqual(p["Guids"]["value"], {"count": 1, "raw": bytes(range(16)).hex()})
        self.assertEqual(p["Mask"]["value"]["raw"], "0100ff")
        self.assertEqual(p["Empty"]["value"], {"count": 0})

    def test_structs_nested_too_deep_stay_hex(self) -> None:
        b = Builder()
        t = Tags(b)
        nest = t.end()
        for _ in range(1500):
            nest = t.struct("Inner", "Deep", nest) + t.end()
        b.export(b.add_import("Core", "Class", 0, "Thing"), 0, "Thing", b.pack("i", 0) + nest)
        package = unrealpkg.read(b.plain())
        value = unrealprops.decode(package, package.exports[0])["properties"][0]["value"]
        for _ in range(100):
            value = value[0]["value"]
        while isinstance(value, list):
            value = value[0]["value"]
        self.assertEqual(set(value), {"raw"})

    def test_a_component_has_its_owner_before_the_net_index(self) -> None:
        package, _ = actor_package()
        mesh = unrealprops.decode(package, package.exports[1])
        self.assertEqual((mesh["template_owner"], mesh["net_index"]), (0, 12))
        self.assertEqual(mesh["properties"], [{"name": "Scale", "type": "FloatProperty", "value": 2.0}])  # fmt: skip
        self.assertEqual(mesh["tail"], {"offset": mesh["size"] - 4, "size": 4})

    def test_an_older_version_has_wide_bools_and_no_enum_names(self) -> None:
        _, actor = actor_package("<", 490)
        p = by_name(actor["properties"])
        self.assertIs(p["bHidden"]["value"], True)
        self.assertIs(p["bNoDelete"]["value"], False)
        self.assertEqual(p["Physics"], {"name": "Physics", "type": "ByteProperty", "value": 3})
        self.assertEqual(p["Tag"]["value"], "Door_2")

    def test_a_class_and_data_that_is_no_list_have_no_properties(self) -> None:
        b = Builder()
        t = Tags(b)
        thing = b.add_import("Core", "Class", 0, "Thing")
        b.export(0, 0, "MyClass", bytes(40))
        b.export(thing, 0, "Noise", b"\x7f" * 40)
        b.export(thing, 0, "Liar", b.pack("i", 0) + t.tag("Big", "IntProperty", bytes(4), size=4000))  # fmt: skip
        b.export(thing, 0, "Typo", b.pack("i", 0) + t.tag("Big", "Thing", bytes(4)) + t.end())
        package = unrealpkg.read(b.plain())
        notes = [unrealprops.decode(package, e) for e in package.exports]
        self.assertEqual([n["properties"] for n in notes], [None] * 4)
        self.assertIn("UnrealScript", notes[0]["note"])
        self.assertIn("no property list", notes[1]["note"])


class CompactProperties(unittest.TestCase):
    """The tags of Unreal Engine 1 and 2."""

    def test_every_tag_kind_of_unreal_engine_2(self) -> None:
        for order in "<>":
            with self.subTest(order=order):
                _, actor = compact_actor(128, order)
                self.assertEqual(actor["class"], "Mover")
                self.assertNotIn("net_index", actor)
                self.assertEqual(actor["state_frame"], {"node": -1, "state_node": -1, "probe_mask": 0x30000008, "latent_action": 0x33, "offset": 300})  # fmt: skip
                self.assertEqual(actor["tail"], {"offset": actor["size"] - 4, "size": 4})
                p = by_name(actor["properties"])
                self.assertEqual(p["Brush"]["value"], {"object": 2, "path": "Mover0.Brush"})
                self.assertEqual(p["Skin"]["value"], {"object": -1, "path": "Engine.Mover"})
                self.assertEqual(p["Location"], {"name": "Location", "type": "StructProperty", "struct": "Vector", "value": {"x": 360.5, "y": -508.25, "z": 317.0}})  # fmt: skip
                self.assertEqual(p["Rotation"]["value"], {"pitch": 0, "yaw": 19744, "roll": -16384})
                self.assertEqual(p["DrawScale"]["value"], 0.5)
                self.assertIs(p["bHidden"]["value"], True)
                self.assertIs(p["bNoDelete"]["value"], False)
                self.assertEqual(p["Tag"]["value"], "Door")
                self.assertEqual((p["Caption"]["value"], p["Long"]["value"]), ("Menü", "x" * 300))
                self.assertEqual(p["Physics"]["value"], 8)
                slots = [p[name]["value"] for name in ("Slots", "Slots[2]", "Slots[300]", "Slots[65541]")]  # fmt: skip
                self.assertEqual(slots, [7, -9, 11, 12])
                self.assertEqual(p["Lookup"]["value"], {"raw": "0000000000"})
                self.assertEqual(p["OldLocation"]["value"], {"x": 1.0, "y": 2.0, "z": 3.0})
                self.assertEqual(p["OldRotation"]["value"], {"pitch": 1, "yaw": 2, "roll": 3})

    def test_type_7_is_a_string_in_engine_1_and_a_delegate_after(self) -> None:
        new = by_name(compact_actor(128)[1]["properties"])["Seven"]
        self.assertEqual(new["type"], "DelegateProperty")
        self.assertEqual(new["value"], {"object": 1, "path": "Mover0", "function": "Finished"})
        b = CompactBuilder(69)
        t = CompactTags(b)
        b.export(b.add_import("Core", "Class", 0, "Thing"), 0, "Thing", t.tag("Seven", "StringProperty", b"old text\0") + t.end())  # fmt: skip
        package = unrealpkg.read(b.plain())
        old = unrealprops.decode(package, package.exports[0])["properties"]
        self.assertEqual(old, [{"name": "Seven", "type": "StringProperty", "value": "old text"}])

    def test_a_struct_has_tags_from_version_118_only(self) -> None:
        tagged = by_name(compact_actor(128)[1]["properties"])
        self.assertEqual(tagged["Pair"]["value"], [{"name": "Count", "type": "IntProperty", "value": 4}])  # fmt: skip
        self.assertEqual(tagged["Region"]["value"], {"raw": "030000000901"})
        members = by_name(compact_actor(100)[1]["properties"])
        self.assertEqual(set(members["Pair"]["value"]), {"raw"})
        self.assertEqual(members["Location"]["value"], {"x": 360.5, "y": -508.25, "z": 317.0})

    def test_a_color_is_red_first_in_engine_1(self) -> None:
        for version, color in ((69, {"r": 0x11, "g": 0x22, "b": 0x33, "a": 0x80}),
                               (128, {"r": 0x33, "g": 0x22, "b": 0x11, "a": 0x80})):  # fmt: skip
            with self.subTest(version=version):
                p = by_name(compact_actor(version)[1]["properties"])
                self.assertEqual(p["Tint"]["value"], color)

    def test_arrays_of_compact_indexes_are_named_index(self) -> None:
        p = by_name(compact_actor()[1]["properties"])
        read = {name: (q["value"].get("kind"), q["value"].get("items")) for name, q in p.items() if q["type"] == "ArrayProperty"}  # fmt: skip
        self.assertEqual(read["Attached"], ("index", [2, -1, 0]))
        self.assertEqual(p["Attached"]["value"]["raw"], "028100")
        self.assertEqual(read["Times"], ("float", [0.0, 1.5, 4.0]))
        self.assertEqual(read["Lines"], ("string", ["one", "two"]))
        self.assertEqual(read["Path"], ("vector", [{"x": 1.0, "y": 2.0, "z": 3.0}, {"x": -4.0, "y": 5.0, "z": 0.0}]))  # fmt: skip
        self.assertEqual(read["Mask"], ("byte", [1, 0, 255]))
        self.assertEqual(read["Zeros"], ("index", [0, 0, 0]))
        self.assertEqual((p["Big"]["value"]["count"], len(p["Big"]["value"]["raw"])), (70000, 140000))  # fmt: skip

    def test_data_that_is_no_list_has_no_properties(self) -> None:
        b = CompactBuilder()
        t = CompactTags(b)
        thing = b.add_import("Core", "Class", 0, "Thing")
        b.export(0, 0, "MyClass", bytes(40))
        b.export(thing, 0, "Noise", b"\x7f" * 40)
        b.export(thing, 0, "Liar", b.name("Big") + bytes([0x72]) + b.pack("i", 4000) + bytes(4))
        b.export(thing, 0, "Typo", b.name("Big") + bytes([0x20]) + bytes(4) + t.end())
        b.export(thing, 0, "Cut", t.int("Big", 1)[:-1])
        package = unrealpkg.read(b.plain())
        notes = [unrealprops.decode(package, e) for e in package.exports]
        self.assertEqual([n["properties"] for n in notes], [None] * 5)
        self.assertIn("UnrealScript", notes[0]["note"])
        self.assertIn("no property list", notes[1]["note"])

    def test_a_levels_tail_is_its_actor_list(self) -> None:
        b = CompactBuilder(69)
        t = CompactTags(b)
        level_class = b.add_import("Core", "Class", 0, "Level")
        actors = b.pack("ii", 4, 6) + b"".join(map(b.index, (3, 0, 2, -1)))
        b.export(level_class, 0, "MyLevel", t.end() + actors + b"URL")
        b.export(-1, 1, "Light0", t.end())
        b.export(-1, 1, "Mover0", t.end())
        b.export(level_class, 0, "Broken", t.end() + b.pack("ii", 99, 99))
        package = unrealpkg.read(b.plain())
        level = unrealprops.decode(package, package.exports[0])
        self.assertEqual(level["tail"]["value"], {"actors": [3, 0, 2, -1], "rest_offset": level["size"] - 3})  # fmt: skip
        self.assertEqual(unrealprops.level_actors(package, package.exports[0]), [2, 1])
        self.assertIn("actor list of 99", unrealprops.decode(package, package.exports[3])["tail"]["error"])  # fmt: skip


class Levels(unittest.TestCase):
    def test_a_levels_tail_is_its_actor_list(self) -> None:
        b = Builder()
        t = Tags(b)
        level_class = b.add_import("Core", "Class", 0, "Level")
        actors = b.pack("ii4i", 1, 4, 3, 0, 2, -1)
        b.export(level_class, 0, "PersistentLevel", b.pack("i", 9) + t.end() + actors + b"URL")
        b.export(-1, 1, "Light", b.pack("i", 0) + t.end())
        b.export(-1, 1, "Door", b.pack("i", 0) + t.end())
        b.export(level_class, 0, "Broken", b.pack("i", 9) + t.end() + b.pack("ii", 1, 99))
        package = unrealpkg.read(b.plain())
        level = unrealprops.decode(package, package.exports[0])
        self.assertEqual(level["tail"]["value"]["actors"], [3, 0, 2, -1])
        self.assertEqual(level["tail"]["value"]["rest_offset"], level["size"] - 3)
        self.assertEqual(unrealprops.level_actors(package, package.exports[0]), [2, 1])
        self.assertIn("actor list of 99", unrealprops.decode(package, package.exports[3])["tail"]["error"])  # fmt: skip
        with self.assertRaisesRegex(unrealpkg.UnrealError, "no actor list"):
            unrealprops.level_actors(package, package.exports[3])

    def test_a_static_mesh_of_version_756_has_its_bounds(self) -> None:
        for licensee, known in ((0, True), (5, False)):
            b = Builder(licensee=licensee)
            t = Tags(b)
            mesh = b.add_import("Core", "Class", 0, "StaticMesh")
            bounds = b.pack("7f", 0.0, -149.5, 10.0, 500.0, 0.25, 500.0, 707.5)
            rest = b"the collision tree and the vertices"
            b.export(mesh, 0, "Plane", b.pack("i", 3) + t.int("LightMapResolution", 32) + t.end() + bounds + b.pack("i", 0) + rest)  # fmt: skip
            b.export(mesh, 0, "Broken", b.pack("i", 3) + t.end() + b.pack("7f", *[0.0] * 3, -1.0, 0.0, 0.0, 1.0) + bytes(4))  # fmt: skip
            b.export(mesh, 0, "Short", b.pack("i", 3) + t.end() + bytes(9))
            package = unrealpkg.read(b.plain())
            tail = unrealprops.decode(package, package.exports[0])["tail"]
            with self.subTest(licensee=licensee):
                self.assertEqual("value" in tail, known)
                if not known:
                    continue
                self.assertEqual(tail["value"]["bounds"], {
                    "origin": {"x": 0.0, "y": -149.5, "z": 10.0},
                    "box_extent": {"x": 500.0, "y": 0.25, "z": 500.0},
                    "sphere_radius": 707.5,
                })  # fmt: skip
                self.assertEqual(tail["value"]["body_setup"], {"object": 0, "path": ""})
                self.assertEqual(tail["value"]["rest_offset"], tail["offset"] + 32)
                for broken in package.exports[1:]:
                    self.assertIn("error", unrealprops.decode(package, broken)["tail"])

    def test_a_games_layout_adds_structs_and_tails(self) -> None:
        b = Builder(licensee=77)
        t = Tags(b)
        thing = b.add_import("Core", "Class", 0, "Thing")
        data = (
            b.pack("i", 0) + t.struct("Pair", "GamePair", b.pack("if", 4, 0.25)) + t.end() + b"\x2a"
        )
        b.export(thing, 0, "Thing", data, number=1)
        package = unrealpkg.read(b.plain())
        self.assertEqual(unrealprops.layout_of(package).game, "generic")
        layout = unrealprops.Layout("test game", {"GamePair": ("if", ("count", "ratio"))},
                                 {"Thing": lambda package, r, end: r.bytes(1)[0]})  # fmt: skip
        unrealprops.LAYOUTS[(756, 77)] = layout
        self.addCleanup(unrealprops.LAYOUTS.pop, (756, 77))
        decoded = unrealprops.decode(package, package.exports[0])
        self.assertEqual(decoded["properties"][0]["value"], {"count": 4, "ratio": 0.25})
        self.assertEqual(decoded["tail"]["value"], 42)


if __name__ == "__main__":
    unittest.main()
