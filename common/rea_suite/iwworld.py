"""The world of a map zone of Infinity Ward's engine on the Xbox 360: where the collision world
(col_map_mp) and the render world (gfx_map) start, and the array counts their headers hold.

  locate(zone, layout) -> World     the two headers' offsets, the map's name, their {count, -1} fields

A map zone streams the collision world as its first asset. The render world comes after the sounds,
animations, menus, materials and models, so reaching it by a walk needs every asset type's layout.
It is found instead by its header: the same map-name index as col_map_mp's first field, then a
count, two {count, -1} fields, {1, -1}, and at +0x28 the vertex {count, -1} (the 360 MP loader reads
`count * 0x2c` bytes there; default_mp.xex 0x823f7300). Checked on Call of Duty 2 (2026-12-09):
exactly one hit in each of the 22 map zones (the disc's 13 MP maps and the 9 DLC maps), and the
vertex count equals the PC release's vertex lump size / 68 for the 14 maps both have.

A {count, -1} field is a count followed by an inline array pointer: the array follows the struct in
the stream. Which array each count is (planes, nodes, leafs, ...) is not named here yet; the counts
are given by their offset in the struct.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from rea_suite.iwzone import INLINE, Zone

HEADER_WORDS = 64  # how far into each header the {count, -1} fields are listed
COUNT_LIMIT = 1 << 24  # a count above this is not a count


@dataclass(frozen=True)
class WorldLayout:
    col_map_type: int
    gfx_map_type: int
    vertex_count_at: int  # gfx_map: the vertex count's offset; the inline pointer follows it
    vertex_size: int  # bytes per vertex in the zone


WORLD_LAYOUTS: dict[str, WorldLayout] = {
    # Asset types from default_mp.xex's name table (0x824d3380): 7 col_map_mp, 8 gfx_map.
    "cod2": WorldLayout(col_map_type=7, gfx_map_type=8, vertex_count_at=0x28, vertex_size=0x2C),
}


@dataclass
class World:
    name: str | None  # the map's .d3dbsp name, from the string table
    col_map_at: int
    gfx_map_at: int
    col_map_counts: list[tuple[int, int]]  # (offset in the struct, count) of each {count, -1}
    gfx_map_counts: list[tuple[int, int]]
    vertex_count: int


def counts(zone: Zone, at: int) -> list[tuple[int, int]]:
    """The {count, -1} fields among the first HEADER_WORDS words after the name at `at`."""
    n = min(HEADER_WORDS, (len(zone.d) - at) // 4)
    words = struct.unpack_from(f">{n}I", zone.d, at)
    return [
        (4 * k, words[k])
        for k in range(1, n - 1)
        if words[k + 1] == INLINE and 0 < words[k] < COUNT_LIMIT
    ]


def _gfx_header(zone: Zone, at: int, name: int, layout: WorldLayout) -> bool:
    if at + layout.vertex_count_at + 8 > len(zone.d):
        return False
    w = struct.unpack_from(">8I", zone.d, at)
    vertices, pointer = struct.unpack_from(">2I", zone.d, at + layout.vertex_count_at)
    return (
        w[0] == name
        and 0 < w[1] < COUNT_LIMIT
        and 0 < w[2] < COUNT_LIMIT
        and w[3] == w[5] == w[7] == INLINE
        and 0 < vertices < COUNT_LIMIT
        and pointer == INLINE
    )


def locate(zone: Zone, layout: WorldLayout) -> World:
    if not zone.assets_read:
        raise ValueError("the asset list is not read: a header this reader does not know")
    kinds = [kind for kind, _ in zone.assets]
    if not kinds or kinds[0] != layout.col_map_type:
        raise ValueError("the zone's first asset is not the collision world: not a map zone")
    if kinds.count(layout.gfx_map_type) != 1:
        raise ValueError(
            f"{kinds.count(layout.gfx_map_type)} render worlds in the asset list, not 1"
        )
    col_at = zone.data_at
    name = zone.u32(col_at)
    if not zone.is_string(name):
        raise ValueError("the collision world's name is not in the string table")
    needle = struct.pack(">I", name)
    hits, at = [], col_at
    while (at := zone.d.find(needle, at + 1)) >= 0:
        if _gfx_header(zone, at, name, layout):
            hits.append(at)
    if len(hits) != 1:
        raise ValueError(f"{len(hits)} render world headers found, not 1")
    gfx_at = hits[0]
    return World(
        name=zone.string(name),
        col_map_at=col_at,
        gfx_map_at=gfx_at,
        col_map_counts=counts(zone, col_at),
        gfx_map_counts=counts(zone, gfx_at),
        vertex_count=zone.u32(gfx_at + layout.vertex_count_at),
    )
