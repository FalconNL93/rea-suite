"""idmodel: an MD2 and an MD3 built here, read back."""

from __future__ import annotations

import struct
import unittest

from rea_suite import idmodel
from rea_suite.idmodel import ModelError


def md2(frames: list[str], skins: list[str], vertices: int = 3) -> bytes:
    frame_size = 40 + 4 * vertices
    skin_bytes = b"".join(struct.pack("<64s", s.encode()) for s in skins)
    frame_bytes = b"".join(
        struct.pack("<6f16s", 1, 2, 3, n, 0, -1, name.encode()) + bytes(4 * vertices)
        for n, name in enumerate(frames)
    )
    skins_at = 68
    frames_at = skins_at + len(skin_bytes)
    end = frames_at + len(frame_bytes)
    header = struct.pack("<4s16i", b"IDP2", 8, 256, 128, frame_size, len(skins), vertices, 0, 0, 0,
                         len(frames), skins_at, end, end, frames_at, end, end)  # fmt: skip
    return header + skin_bytes + frame_bytes


def md3(frames: list[str], tags: list[str], surfaces: list[tuple[str, list[str]]]) -> bytes:
    frame_bytes = b"".join(struct.pack("<10f16s", -1, -2, -3, 1, 2, 3, 0, 0, n, 9.5, name.encode()) for n, name in enumerate(frames))  # fmt: skip
    tag_bytes = b"".join(
        struct.pack("<64s12f", name.encode(), f, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1)
        for f in range(len(frames))
        for name in tags
    )
    surface_bytes = b""
    for name, shaders in surfaces:
        shader_bytes = b"".join(struct.pack("<64si", s.encode(), k) for k, s in enumerate(shaders))
        size = 108 + len(shader_bytes) + 8  # 8 bytes stand in for the triangles and vertices
        surface_bytes += struct.pack("<4s64s10i", b"IDP3", name.encode(), 0, len(frames), len(shaders),
                                     4, 2, size - 8, 108, size, size, size)  # fmt: skip
        surface_bytes += shader_bytes + bytes(8)
    frames_at = 108
    tags_at = frames_at + len(frame_bytes)
    surfaces_at = tags_at + len(tag_bytes)
    end = surfaces_at + len(surface_bytes)
    header = struct.pack("<4si64s9i", b"IDP3", 15, b"models/test.md3", 0, len(frames), len(tags),
                         len(surfaces), 0, frames_at, tags_at, surfaces_at, end)  # fmt: skip
    return header + frame_bytes + tag_bytes + surface_bytes


class Md2Test(unittest.TestCase):
    def test_the_header_the_skins_and_the_frames_read_back(self) -> None:
        model = idmodel.read(md2(["stand01", "run1"], ["models/a/skin.pcx"]))
        self.assertEqual((model["format"], model["version"], model["frames"], model["vertices"]), ("MD2", 8, 2, 3))  # fmt: skip
        self.assertEqual((model["skin_width"], model["skin_height"]), (256, 128))
        self.assertEqual(model["skin_names"], ["models/a/skin.pcx"])
        self.assertEqual(model["frame_list"][1], {"name": "run1", "scale": [1.0, 2.0, 3.0], "translate": [1.0, 0.0, -1.0]})  # fmt: skip

    def test_a_cut_file_and_another_version_are_refused(self) -> None:
        data = md2(["a", "b"], ["s"])
        for bad in (data[:-10], data[:40], data[:4] + struct.pack("<i", 7) + data[8:]):
            with self.assertRaises(ModelError):
                idmodel.read(bad)


class Md3Test(unittest.TestCase):
    def test_frames_tags_and_surfaces_read_back(self) -> None:
        data = md3(["f0", "f1"], ["tag_head", "tag_weapon"], [("body", ["skin_a", "skin_b"]), ("legs", [])])  # fmt: skip
        model = idmodel.read(data)
        self.assertEqual((model["format"], model["name"], model["end_offset"]), ("MD3", "models/test.md3", len(data)))  # fmt: skip
        self.assertEqual(model["frame_list"][1]["name"], "f1")
        self.assertEqual(model["frame_list"][1]["origin"], [0.0, 0.0, 1.0])
        self.assertEqual(model["frame_list"][0]["radius"], 9.5)
        self.assertEqual([(t["frame"], t["name"]) for t in model["tag_list"]],
                         [(0, "tag_head"), (0, "tag_weapon"), (1, "tag_head"), (1, "tag_weapon")])  # fmt: skip
        self.assertEqual(model["tag_list"][2]["origin"], [1.0, 0.0, 0.0])
        self.assertEqual(model["tag_list"][0]["axis"], [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]])  # fmt: skip
        body, legs = model["surface_list"]
        self.assertEqual((body["name"], body["vertices"], body["triangles"]), ("body", 4, 2))
        self.assertEqual(body["shaders"], [{"name": "skin_a", "index": 0}, {"name": "skin_b", "index": 1}])  # fmt: skip
        self.assertEqual((legs["name"], legs["offset"]), ("legs", body["offset"] + body["size"]))

    def test_a_surface_without_its_signature_and_a_cut_file_are_refused(self) -> None:
        data = md3(["f0"], ["t"], [("body", ["s"])])
        at = idmodel.read(data)["surface_list"][0]["offset"]
        for bad in (data[:at] + b"JUNK" + data[at + 4 :], data[:-20], data[:100], b"IDP9" + data[4:]):  # fmt: skip
            with self.assertRaises(ModelError):
                idmodel.read(bad)


if __name__ == "__main__":
    unittest.main()
