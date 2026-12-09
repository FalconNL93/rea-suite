"""iwgfx on a crafted render world in memory, in CoD2's layout: no game bytes."""

from __future__ import annotations

import struct
import unittest
from collections import Counter

from rea_suite import iwgfx, xenon, xenos
from rea_suite.iwload import Loaded

G = 0x10000000
L = iwgfx.GFX_LAYOUTS["cod2"]


class Builder:
    def __init__(self) -> None:
        self.m = xenon.Memory()
        self.at = 0x20000000

    def put(self, data: bytes) -> int:
        a = self.at
        self.m.write(a, data)
        self.at += (len(data) + 15) & ~15
        return a

    def array(self, spec: tuple[int, int], records: list[bytes]) -> list[int]:
        a = self.put(b"".join(records))
        self.m.w32(G + spec[0], len(records))
        self.m.w32(G + spec[0] + 4, a)
        return [a + spec[1] * k for k in range(len(records))]


def floats(*v: float) -> bytes:
    return struct.pack(f">{len(v)}f", *v)


def world() -> Loaded:
    b = Builder()
    b.m.w32(G, b.put(b"maps/mp/mp_test.d3dbsp\0"))
    b.m.w32(G + 4, b.put(b"mp_test\0"))

    material = b.put(struct.pack(">I", b.put(b"wood\0")))
    indices = b.put(struct.pack(">3H", 0, 1, 2))
    tri = b.put(
        struct.pack(">I", 6) + floats(0, 0, 0, 1, 1, 1) + struct.pack(">IHHI", 4, 3, 3, indices)
    )
    b.array(L.surfaces, [struct.pack(">Ih2xI", material, 1, tri)])

    vertex = floats(1, 2, 3) + struct.pack(">II", 0x1FF, 0xFF102030) + floats(0.5, 0.25, 0, 1)
    b.array(L.vertices, [vertex + struct.pack(">II", 0x1FF << 10, 0x1FF << 20)])

    # One light map: three 32x32 images of 4-byte texels, one 64x64 of 1 byte, all tiled.
    images = []
    for size, side, fmt in ((4, 32, 6), (4, 32, 6), (4, 32, 6), (1, 64, 2)):
        linear = bytes((k * 7) & 0xFF for k in range(side * side * size))
        tiled = bytearray(xenos.level_size(side, side, size, side))
        for y in range(side):
            for x in range(side):
                o = xenos.tiled_offset(x, y, side, size) * size
                tiled[o : o + size] = linear[(y * side + x) * size : (y * side + x + 1) * size]
        texture = b.put(struct.pack(">3I", 0, 0, fmt))
        name = b.put(b"*lightmap0_%d\0" % len(images))
        pixels = b.put(bytes(tiled))
        header = struct.pack(">IIIIHHIII", 3, texture, 0, len(tiled), side, side, 0, pixels, 0)
        images.append((b.put(header[:0x20] + struct.pack(">I", name)), linear))
    b.array(L.lightmaps, [struct.pack(">4I", *(a for a, _ in images))])

    b.array(L.light_grid_entries, [struct.pack(">IBBH", 0x01020304, 5, 6, 0x0708)])
    b.array(L.light_grid_colors, [bytes(range(24))])
    b.array(L.cull_groups, [floats(0, 0, 0, 1, 1, 1) + struct.pack(">II", 1, 0)])
    b.array(L.submodels, [floats(0, 0, 0, 1, 1, 1) + struct.pack(">II", 1, 0)])

    # Two cells; cell 0 has a tree of a root and one child, a portal into cell 1, cull group 0.
    child = floats(0, 0, 0, 1, 1, 1) + struct.pack(">6I", 1, 0, 0, 0, 0, 0)
    kids = b.put(child)
    models = b.put(struct.pack(">2I", 4, 5))
    root = b.put(floats(0, 0, 0, 1, 1, 1) + struct.pack(">6I", 1, 0, 2, models, 1, kids))
    leaf_root = b.put(floats(0, 0, 0, 1, 1, 1) + struct.pack(">6I", 0, 0, 0, 0, 0, 0))
    cull = b.put(struct.pack(">I", 0))
    cells = b.array(L.cells, [bytes(0x3C), bytes(0x3C)])
    verts = b.put(floats(0, 0, 8, 1, 0, 8, 1, 1, 8))
    portal = b.put(
        bytes(8) + floats(0, 0, 1, -8) + bytes(4) + struct.pack(">II", cells[1], verts) + b"\3"
    )
    b.m.write(
        cells[0],
        bytes(4) + floats(0, 0, 0, 1, 1, 1) + struct.pack(">IIIII", root, 1, portal, 1, cull),
    )
    b.m.write(
        cells[1], bytes(4) + floats(0, 0, 0, 2, 2, 2) + struct.pack(">IIIII", leaf_root, 0, 0, 0, 0)
    )

    sprite = b.put(struct.pack(">I", b.put(b"sun_test\0")))
    sun = struct.pack(">II", sprite, 0) + floats(28.5, 357.75, 0.125, 606.75, 1, 0.625)
    sun += struct.pack(">II", 260, 299) + floats(0.5, 0.875, 0.375) + struct.pack(">II", 500, 1000)
    sun += (
        floats(0.9375, 0.9921875, 0.4375) + struct.pack(">II", 776, 3000) + floats(-0.5, 0.25, 0.75)
    )
    b.m.write(G + L.sun, sun)

    node = struct.pack(">6I", 0xFFFFFFFF, 0, 0xFFFFFFFE, 0, 0, 0)
    b.array(L.nodes, [node, struct.pack(">6I", 0, 0, 1, 3, 0, 0)])
    loaded = Loaded(b.m, [(7, 0x30000000), (8, G)], [], 0, 0, Counter())
    loaded.linear = [linear for _, linear in images]  # type: ignore[attr-defined]
    return loaded


class IwGfxTest(unittest.TestCase):
    def test_a_crafted_world(self) -> None:
        loaded = world()
        g = iwgfx.read(loaded, L)
        self.assertEqual((g.name, g.bsp_name), ("maps/mp/mp_test.d3dbsp", "mp_test"))
        s = g.surfaces[0]
        self.assertEqual(
            (s.material, s.lightmap, s.first_vertex, s.vertex_count), ("wood", 1, 4, 3)
        )
        self.assertEqual(s.indices, (0, 1, 2))
        v = g.vertices[0]
        self.assertEqual(
            (v.position, v.color, v.uv, v.lightmap_uv), ((1, 2, 3), 0xFF102030, (0.5, 0.25), (0, 1))
        )
        self.assertEqual(iwgfx.unpack_normal(v.normal), (1.0, 0.0, 0.0))
        self.assertEqual(iwgfx.unpack_normal(v.binormal), (0.0, 1.0, 0.0))
        self.assertEqual(iwgfx.unpack_normal(v.tangent), (0.0, 0.0, 1.0))
        self.assertEqual(iwgfx.unpack_normal(0x201), (-1.0, 0.0, 0.0))
        self.assertEqual([im.texels for im in g.lightmaps[0]], loaded.linear)  # type: ignore[attr-defined]
        self.assertEqual([im.name for im in g.lightmaps[0]][3], "*lightmap0_3")
        self.assertEqual(g.light_grid_entries, [(0x01020304, 5, 6, 0x0708)])
        self.assertEqual(g.light_grid_colors, bytes(range(24)))
        self.assertEqual((g.cull_groups[0].first_surface, g.cull_groups[0].surface_count), (0, 1))
        self.assertEqual((g.submodels[0].first_surface, g.submodels[0].surface_count), (0, 1))
        cell = g.cells[0]
        self.assertEqual((cell.tree.surface_count, cell.tree.static_models), (1, (4, 5)))
        self.assertEqual([c.surface_count for c in cell.tree.children], [1])
        self.assertEqual(cell.cull_groups, (0,))
        p = cell.portals[0]
        self.assertEqual((p.normal, p.dist, p.cell, len(p.vertices)), ((0, 0, 1), 8, 1, 3))
        self.assertEqual(g.cells[1].portals, [])
        self.assertEqual((g.node_count, g.leafs), (1, [(1, 3)]))
        sun = g.sun
        self.assertEqual((sun.sprite, sun.flare, sun.sprite_size), ("sun_test", None, 28.5))
        self.assertEqual(sun.flare_sizes, (357.75, 606.75))
        self.assertEqual((sun.flare_cosines, sun.flare_max_alpha), ((0.125, 1), 0.625))
        self.assertEqual(
            (sun.flare_fade_ms, sun.blind_fade_ms, sun.glare_fade_ms),
            ((260, 299), (500, 1000), (776, 3000)),
        )
        self.assertEqual((sun.blind_cosines, sun.blind_max_darken), ((0.5, 0.875), 0.375))
        self.assertEqual((sun.glare_cosines, sun.glare_max_lighten), ((0.9375, 0.9921875), 0.4375))
        self.assertEqual(sun.direction, (-0.5, 0.25, 0.75))

    def test_one_gfx_map_is_needed(self) -> None:
        loaded = world()
        loaded.assets = [(7, 0)]
        with self.assertRaisesRegex(ValueError, "0 gfx_map"):
            iwgfx.read(loaded, L)


if __name__ == "__main__":
    unittest.main()
