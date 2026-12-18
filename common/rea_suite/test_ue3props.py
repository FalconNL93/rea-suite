"""ue3props on synthetic objects built here (the layout ue3props.py describes): every tag kind, the
struct and array readings, the three places a property list starts, and a Level's actor list."""

from __future__ import annotations

import unittest

from rea_suite import ue3pkg, ue3props
from rea_suite.test_ue3pkg import Builder
from rea_suite.ue3props import RF_HAS_STACK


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


def by_name(properties: list[dict]) -> dict:
    return {p["name"] + (f"[{p['index']}]" if "index" in p else ""): p for p in properties}


def actor_package(order: str = ">", version: int = 756) -> tuple[ue3pkg.Package, dict]:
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
    package = ue3pkg.read(b.plain())
    return package, ue3props.decode(package, package.exports[0])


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
                self.assertEqual(ue3props.find(actor["properties"], "DrawScale"), 0.5)
                self.assertIsNone(ue3props.find(actor["properties"], "Nothing"))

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
        package = ue3pkg.read(b.plain())
        value = ue3props.decode(package, package.exports[0])["properties"][0]["value"]
        for _ in range(100):
            value = value[0]["value"]
        while isinstance(value, list):
            value = value[0]["value"]
        self.assertEqual(set(value), {"raw"})

    def test_a_component_has_its_owner_before_the_net_index(self) -> None:
        package, _ = actor_package()
        mesh = ue3props.decode(package, package.exports[1])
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
        package = ue3pkg.read(b.plain())
        notes = [ue3props.decode(package, e) for e in package.exports]
        self.assertEqual([n["properties"] for n in notes], [None] * 4)
        self.assertIn("UnrealScript", notes[0]["note"])
        self.assertIn("no property list", notes[1]["note"])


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
        package = ue3pkg.read(b.plain())
        level = ue3props.decode(package, package.exports[0])
        self.assertEqual(level["tail"]["value"]["actors"], [3, 0, 2, -1])
        self.assertEqual(level["tail"]["value"]["rest_offset"], level["size"] - 3)
        self.assertEqual(ue3props.level_actors(package, package.exports[0]), [2, 1])
        self.assertIn("actor list of 99", ue3props.decode(package, package.exports[3])["tail"]["error"])  # fmt: skip
        with self.assertRaisesRegex(ue3pkg.Ue3Error, "no actor list"):
            ue3props.level_actors(package, package.exports[3])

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
            package = ue3pkg.read(b.plain())
            tail = ue3props.decode(package, package.exports[0])["tail"]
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
                    self.assertIn("error", ue3props.decode(package, broken)["tail"])

    def test_a_games_layout_adds_structs_and_tails(self) -> None:
        b = Builder(licensee=77)
        t = Tags(b)
        thing = b.add_import("Core", "Class", 0, "Thing")
        data = (
            b.pack("i", 0) + t.struct("Pair", "GamePair", b.pack("if", 4, 0.25)) + t.end() + b"\x2a"
        )
        b.export(thing, 0, "Thing", data, number=1)
        package = ue3pkg.read(b.plain())
        self.assertEqual(ue3props.layout_of(package).game, "generic")
        layout = ue3props.Layout("test game", {"GamePair": ("if", ("count", "ratio"))},
                                 {"Thing": lambda package, r, end: r.bytes(1)[0]})  # fmt: skip
        ue3props.LAYOUTS[(756, 77)] = layout
        self.addCleanup(ue3props.LAYOUTS.pop, (756, 77))
        decoded = ue3props.decode(package, package.exports[0])
        self.assertEqual(decoded["properties"][0]["value"], {"count": 4, "ratio": 0.25})
        self.assertEqual(decoded["tail"]["value"], 42)


if __name__ == "__main__":
    unittest.main()
