"""The render world (gfx_map) of a 360 map zone, read from memory after iwload ran the title's own
loader: surfaces, vertices, light maps, the light grid, cells with their portals and surface trees,
cull groups, the render nodes and leafs, the submodels, and the sun.

  read(loaded, layout) -> GfxWorld        loaded: iwload.load() of a map zone

The structures are the game's in-memory ones, with pointers; this reader turns each pointer into an
index or a nested list and decodes nothing a PC writer must decide on: vertex vectors come as the
360 packs them (decode with `unpack_normal`), light maps as untiled texels in the 360's byte order.

CoD2's layout (default_mp.xex, gfx_map loader 0x824087a0, 2026-12-09). Checked on mp_carentan
against the PC release's lumps: the light maps (after a 4-byte reverse of the 32-bit texels), the
light grid, cull groups, cells, portals, portal vertices and surface trees give PC's lumps byte for
byte; positions, texture coordinates and colors equal PC's floats, and the packed vectors are within
one step (1/511) of them on the 14 maps both versions have.

The sun is the PC release's sun/<map>.sun in the form the renderer uses: each angle as its cosine,
the flare sizes halved, the fades in whole milliseconds, and r_sun_fx_position as a unit vector
(checked on the 10 maps both versions ship with a .sun: every value matches PC's within that
rounding). A map that PC ships without a .sun has an all-zero sun here.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from rea_suite import xenos
from rea_suite.iwload import Loaded
from rea_suite.xenon import Memory


@dataclass(frozen=True)
class GfxLayout:
    gfx_map_type: int
    nodes: tuple[int, int]  # (count offset, record size): render nodes, then leafs
    surfaces: tuple[int, int]
    vertices: tuple[int, int]
    cull_groups: tuple[int, int]
    cells: tuple[int, int]
    lightmaps: tuple[int, int]  # each record: a pointer per light map image
    light_grid_entries: tuple[int, int]
    light_grid_colors: tuple[int, int]
    submodels: tuple[int, int]
    lightmap_images: int
    sun: int  # the sun record, inline


GFX_LAYOUTS: dict[str, GfxLayout] = {
    # Every pair is {count, pointer} at the offset; the record sizes are the loader's.
    "cod2": GfxLayout(
        gfx_map_type=8,
        nodes=(0x08, 0x18),
        surfaces=(0x10, 0x0C),
        vertices=(0x28, 0x2C),
        cull_groups=(0xFC, 0x20),
        cells=(0x10C, 0x3C),
        lightmaps=(0x114, 0x10),
        light_grid_entries=(0x12C, 0x08),
        light_grid_colors=(0x134, 0x18),
        submodels=(0x13C, 0x20),
        lightmap_images=4,
        sun=0x16C,
    ),
}

# Xenos texture formats a light map uses, with their bytes per texel.
TEXEL_BYTES = {2: 1, 6: 4}  # k_8, k_8_8_8_8


@dataclass
class Surface:
    material: str
    lightmap: int
    first_vertex: int
    vertex_count: int
    indices: tuple[int, ...]  # relative to first_vertex


@dataclass
class Vertex:
    position: tuple[float, float, float]
    normal: int  # packed: unpack_normal()
    color: int  # 0xAARRGGBB
    uv: tuple[float, float]
    lightmap_uv: tuple[float, float]
    binormal: int  # packed
    tangent: int  # packed


@dataclass
class Image:
    name: str
    width: int
    height: int
    texel_bytes: int
    texels: bytes  # rows of texels, untiled, each texel in the 360's byte order


@dataclass
class AabbNode:
    bounds: tuple[float, ...]
    first_surface: int
    surface_count: int
    static_models: tuple[int, ...]
    children: list[AabbNode] = field(default_factory=list)


@dataclass
class Portal:
    normal: tuple[float, float, float]
    dist: float
    cell: int
    vertices: list[tuple[float, float, float]]


@dataclass
class Cell:
    bounds: tuple[float, ...]
    tree: AabbNode
    portals: list[Portal]
    cull_groups: tuple[int, ...]
    extra: tuple[int, ...]  # a second index list; empty in every CoD2 map checked


@dataclass
class Range:
    bounds: tuple[float, ...]
    first_surface: int
    surface_count: int


@dataclass
class Sun:
    """PC's r_sunsprite_*, r_sunflare_*, r_sunblind_*, r_sunglare_* and r_sun_fx_position."""

    sprite: str | None  # material names
    flare: str | None
    sprite_size: float
    flare_sizes: tuple[float, float]  # min, max: half of PC's
    flare_cosines: tuple[float, float]  # min, max angle
    flare_max_alpha: float
    flare_fade_ms: tuple[int, int]  # in, out
    blind_cosines: tuple[float, float]
    blind_max_darken: float
    blind_fade_ms: tuple[int, int]
    glare_cosines: tuple[float, float]
    glare_max_lighten: float
    glare_fade_ms: tuple[int, int]
    direction: tuple[float, float, float]  # toward the sun


@dataclass
class GfxWorld:
    name: str
    bsp_name: str
    surfaces: list[Surface]
    vertices: list[Vertex]
    lightmaps: list[list[Image]]
    light_grid_entries: list[tuple[int, int, int, int]]  # (u32, u8, u8, u16)
    light_grid_colors: bytes
    cull_groups: list[Range]
    cells: list[Cell]
    node_count: int
    leafs: list[tuple[int, int]]  # (cell, cluster); -1 for none
    submodels: list[Range]
    sun: Sun


def unpack_normal(packed: int) -> tuple[float, float, float]:
    """A unit vector packed in 10:10:10 signed fields, x in the low bits, scaled by 511."""
    out = []
    for shift in (0, 10, 20):
        v = (packed >> shift) & 0x3FF
        out.append((v - 1024 if v >= 512 else v) / 511.0)
    return out[0], out[1], out[2]


def _s32(v: int) -> int:
    return v - (1 << 32) if v >> 31 else v


def find(loaded: Loaded, layout: GfxLayout) -> int:
    hits = [a for t, a in loaded.assets if t == layout.gfx_map_type]
    if len(hits) != 1:
        raise ValueError(f"{len(hits)} gfx_map assets in the zone, one expected")
    return hits[0]


def read(loaded: Loaded, layout: GfxLayout) -> GfxWorld:
    m = loaded.memory
    g = find(loaded, layout)

    def array(spec: tuple[int, int]) -> list[int]:
        count, ptr = m.u32(g + spec[0]), m.u32(g + spec[0] + 4)
        return [ptr + spec[1] * k for k in range(count)]

    def floats(a: int, n: int) -> tuple[float, ...]:
        return struct.unpack(f">{n}f", m.read(a, 4 * n))

    surfaces = []
    for r in array(layout.surfaces):
        tri = m.u32(r + 8)
        count, ptr = m.u16(tri + 0x22), m.u32(tri + 0x24)
        surfaces.append(
            Surface(
                material=m.cstring(m.u32(m.u32(r))),
                lightmap=struct.unpack(">h", m.read(r + 4, 2))[0],
                first_vertex=m.u32(tri + 0x1C),
                vertex_count=m.u16(tri + 0x20),
                indices=struct.unpack(f">{count}H", m.read(ptr, 2 * count)),
            )
        )

    count, ptr = m.u32(g + layout.vertices[0]), m.u32(g + layout.vertices[0] + 4)
    raw = m.read(ptr, layout.vertices[1] * count)
    vertices = []
    for k in range(0, len(raw), layout.vertices[1]):
        x, y, z, normal, color, u, v, lu, lv, binormal, tangent = struct.unpack_from(
            ">3fII4fII", raw, k
        )
        vertices.append(Vertex((x, y, z), normal, color, (u, v), (lu, lv), binormal, tangent))

    lightmaps = []
    for r in array(layout.lightmaps):
        images = []
        for k in range(layout.lightmap_images):
            im = m.u32(r + 4 * k)
            width, height = m.u16(im + 0x10), m.u16(im + 0x12)
            fmt = m.u32(m.u32(im + 4) + 8) & 0x3F
            if fmt not in TEXEL_BYTES:
                raise ValueError(f"light map image {k}: texture format {fmt} is not read here")
            size = TEXEL_BYTES[fmt]
            tiled = m.read(m.u32(im + 0x18), m.u32(im + 0x0C))
            texels = xenos.untile(tiled, width, height, size, width)
            images.append(Image(m.cstring(m.u32(im + 0x20)), width, height, size, texels))
        lightmaps.append(images)

    entries = [struct.unpack(">IBBH", m.read(a, 8)) for a in array(layout.light_grid_entries)]
    count, ptr = m.u32(g + layout.light_grid_colors[0]), m.u32(g + layout.light_grid_colors[0] + 4)
    colors = m.read(ptr, layout.light_grid_colors[1] * count)

    def ranges(spec: tuple[int, int]) -> list[Range]:
        return [Range(floats(a, 6), m.u32(a + 0x1C), m.u32(a + 0x18)) for a in array(spec)]

    cell_records = array(layout.cells)
    cell_index = {a: k for k, a in enumerate(cell_records)}

    def tree(a: int) -> AabbNode:
        n, at = m.u32(a + 0x20), m.u32(a + 0x24)
        node = AabbNode(
            floats(a, 6),
            m.u32(a + 0x1C),
            m.u32(a + 0x18),
            struct.unpack(f">{n}I", m.read(at, 4 * n)),
        )
        kids, at = m.u32(a + 0x28), m.u32(a + 0x2C)
        node.children = [tree(at + 0x30 * k) for k in range(kids)]
        return node

    def u32s(count_at: int) -> tuple[int, ...]:
        n, at = m.u32(count_at), m.u32(count_at + 4)
        return struct.unpack(f">{n}I", m.read(at, 4 * n))

    cells = []
    for c in cell_records:
        portals = []
        for k in range(m.u32(c + 0x20)):
            p = m.u32(c + 0x24) + 0x44 * k
            nv, at = m.u8(p + 0x24), m.u32(p + 0x20)
            portals.append(
                Portal(
                    floats(p + 8, 3),
                    -floats(p + 0x14, 1)[0],
                    cell_index[m.u32(p + 0x1C)],
                    [floats(at + 12 * q, 3) for q in range(nv)],
                )
            )
        cells.append(
            Cell(floats(c + 4, 6), tree(m.u32(c + 0x1C)), portals, u32s(c + 0x28), u32s(c + 0x30))
        )

    records = array(layout.nodes)
    nodes = sum(m.u32(a) == 0xFFFFFFFF for a in records)
    if any(m.u32(a) == 0xFFFFFFFF for a in records[nodes:]):
        raise ValueError("the render nodes are not all before the leafs")
    leafs = [(_s32(m.u32(a + 8)), _s32(m.u32(a + 12))) for a in records[nodes:]]

    return GfxWorld(
        name=m.cstring(m.u32(g)),
        bsp_name=m.cstring(m.u32(g + 4)),
        surfaces=surfaces,
        vertices=vertices,
        lightmaps=lightmaps,
        light_grid_entries=entries,
        light_grid_colors=colors,
        cull_groups=ranges(layout.cull_groups),
        cells=cells,
        node_count=nodes,
        leafs=leafs,
        submodels=ranges(layout.submodels),
        sun=_sun(m, g + layout.sun),
    )


def _sun(m: Memory, at: int) -> Sun:
    def material(p: int) -> str | None:
        return m.cstring(m.u32(p)) if p else None

    sprite, flare = m.u32(at), m.u32(at + 4)
    f = struct.unpack(">6fII3fII3fII3f", m.read(at + 8, 0x54))
    return Sun(
        sprite=material(sprite),
        flare=material(flare),
        sprite_size=f[0],
        flare_sizes=(f[1], f[3]),
        flare_cosines=(f[2], f[4]),
        flare_max_alpha=f[5],
        flare_fade_ms=(f[6], f[7]),
        blind_cosines=(f[8], f[9]),
        blind_max_darken=f[10],
        blind_fade_ms=(f[11], f[12]),
        glare_cosines=(f[13], f[14]),
        glare_max_lighten=f[15],
        glare_fade_ms=(f[16], f[17]),
        direction=(f[18], f[19], f[20]),
    )
