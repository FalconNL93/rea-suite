"""The collision world (col_map_mp) of an Xbox 360 map zone of Infinity Ward's engine: where each of
its arrays is in the zone, and its planes.

  read(zone, col_map_at, layout) -> Collision     the arrays by name, the planes, each user's plane

The header (0x110 bytes in CoD2) holds a {count, pointer} per array. The loader (CoD2 MP:
default_mp.xex 0x82408c28) reads the arrays in a fixed order, each as `count x record` bytes, and
after an array the data its records point to. The first array, the static models, holds whole
xmodels, so the walk starts at the second, the materials. The materials are found by their shape:
`count` records of a 64-byte NUL-padded name and two flag words. The walk is checked by where it
ends: exactly at the entity text, whose length the header gives.

Planes are 20 bytes (normal, distance, type and sign bits). A brush side or a node points to one:
-1 means "inline here" (the plane's first use), any other value is a block reference,
(block << 28 | memory offset) + 1, to a plane inlined before. References are resolved by the memory
offset each inline plane got. The memory offset of the walk's start is one constant for the whole
world: the partitions' lowest triangle pointer gives it, and their lowest border pointer and the
leaf brush nodes' lowest list pointer must agree. Every other pointer (planes, brush sides, leaf
brushes) is resolved with it and must land exactly on a record.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field

from rea_suite.iwzone import INLINE, Zone

PLANE = 20


@dataclass(frozen=True)
class CollisionLayout:
    # (name, count offset in the header, record size, alignment), in the loader's order from the
    # materials on; the arrays with data behind their records are walked by name below.
    arrays: tuple[tuple[str, int, int, int], ...]
    entity_count_at: int
    vis_counts_at: tuple[int, int]  # clusters, bytes per cluster
    brush_count_at: int  # a 16-bit count in the high half of this word
    header_size: int
    name_size: int = 64


LAYOUTS: dict[str, CollisionLayout] = {
    # default_mp.xex: 0x82408c28 and its sub-loaders; the PC lump each array becomes is in the cod2
    # port's docs/research/re/x360-world.md.
    "cod2": CollisionLayout(
        arrays=(
            ("materials", 0x0C, 0x48, 4),
            ("brushsides", 0x14, 8, 4),
            ("nodes", 0x1C, 8, 4),
            ("leafs", 0x24, 0x2C, 4),
            ("leafbrushes", 0x34, 2, 2),
            ("leafbrushnodes", 0x2C, 0x14, 4),
            ("leafsurfaces", 0x3C, 4, 4),
            ("verts", 0x44, 0xC, 4),
            ("edges", 0x4C, 0x30, 4),
            ("triangles", 0x54, 0x48, 4),
            ("borders", 0x5C, 0x1C, 4),
            ("partitions", 0x64, 0xC, 4),
            ("aabbtrees", 0x6C, 0x20, 4),
            ("submodels", 0x74, 0x48, 4),
            ("brushes", 0x7C, 0x30, 4),
        ),
        entity_count_at=0x94,
        vis_counts_at=(0x84, 0x88),
        brush_count_at=0x7C,
        header_size=0x110,
    ),
}


@dataclass
class Array:
    offset: int  # in the zone
    count: int
    record: int
    memory: int = 0  # in the loaded zone's memory, from the walk's start (the materials)


@dataclass
class Collision:
    arrays: dict[str, Array]
    planes: list[bytes]  # the 20-byte plane records, in the order of first use
    # per plane user ("brushsides", "nodes"): each record's plane index, or None (no plane)
    plane_of: dict[str, list[int | None]] = field(default_factory=dict)
    visibility: Array | None = None
    entities: Array | None = None
    # The memory offset of the walk's start, as the arrays' pointers give it (see _array_constant).
    memory_constant: int = 0
    # Per leaf brush node: its brush list (a leaf of the tree) or the nodes under it (children).
    leaf_brush_nodes: list[list[int] | tuple[int, ...]] = field(default_factory=list)
    brush_first_side: list[int] = field(default_factory=list)  # per brush: its first brush side
    partition_refs: list[tuple[int, int]] = field(default_factory=list)  # first triangle, border

    def leaf_brushes(self, node: int) -> list[int]:
        """The brushes under a leaf brush node, each once, in the tree's order. Node 0 is the
        empty root every brushless leaf points to."""
        out: list[int] = []
        seen: set[int] = set()
        stack = [node] if node else []
        while stack:
            n = self.leaf_brush_nodes[stack.pop()]
            if isinstance(n, list):
                out.extend(b for b in n if not (b in seen or seen.add(b)))
            else:
                stack.extend(reversed(n))
        return out


class _Walk:
    def __init__(self, data: bytes, at: int):
        self.d, self.at, self.mem = data, at, 0
        self.planes: list[bytes] = []
        self.plane_mem: list[dict[int, int]] = []  # per array that inlines planes: memory -> plane
        self.pending: list[tuple[str, int, int]] = []  # user, record, memory offset referred to

    def u32(self, at: int) -> int:
        return struct.unpack_from(">I", self.d, at)[0]

    def take(self, size: int, align: int = 4) -> int:
        """The next `size` bytes of the stream; the memory cursor is aligned first."""
        self.mem = (self.mem + align - 1) & ~(align - 1)
        self.last_mem = self.mem
        at = self.at
        self.at += size
        self.mem += size
        if self.at > len(self.d):
            raise ValueError("the collision world runs past the zone's end")
        return at

    def plane(self, user: str, record: int, pointer: int, out: list) -> None:
        if pointer == INLINE:
            mem = (self.mem + 3) & ~3
            at = self.take(PLANE)
            self.plane_mem[-1][mem] = len(self.planes)
            self.planes.append(self.d[at : at + PLANE])
            out[record] = len(self.planes) - 1
        elif pointer:
            self.pending.append((user, record, (pointer - 1) & 0x0FFFFFFF))


def _find_materials(d: bytes, start: int, count: int, name_size: int) -> int:
    """The first place after `start` holding `count` records of a NUL-padded printable name and
    two flag words. A record found is followed back record by record to the array's start (the
    bytes before the array may be printable, so a name match may begin early); a run is tried once."""
    record = name_size + 8
    shape = re.compile(rb"[\x21-\x7e][\x20-\x7e]*\x00")

    def is_record(at: int) -> bool:
        if at < start or at + name_size > len(d):
            return False
        name = d[at : at + name_size]
        head = shape.match(name)
        return bool(head) and not name[head.end() :].strip(b"\x00")

    tried = (0, 0)  # the last run tried: a record aligned with it is not tried again
    for m in re.finditer(rb"(?<![\x20-\x7e])[\x21-\x7e][\x20-\x7e]{1,62}\x00", d[start:]):
        at = start + m.start()
        if tried[0] <= at < tried[1] and (at - tried[0]) % record == 0:
            continue
        while is_record(at - record):
            at -= record
        run = 0
        while run < count and is_record(at + record * run):
            run += 1
        if run == count:
            return at
        tried = (at, at + record * max(run, 1))
    raise ValueError("the materials array is not found")


def read(zone: Zone, col_map_at: int, layout: CollisionLayout) -> Collision:
    d = zone.d

    def count(offset: int) -> int:
        return struct.unpack_from(">I", d, col_map_at + offset)[0]

    first = layout.arrays[0]
    start = _find_materials(d, col_map_at + layout.header_size, count(first[1]), layout.name_size)
    w = _Walk(d, start)
    arrays: dict[str, Array] = {}
    plane_of: dict[str, list[int | None]] = {}
    leaf_nodes: list = []
    lists: dict[int, tuple[int, int]] = {}  # leaf brush node -> (memory offset, count)
    for name, at, record, align in layout.arrays:
        n = count(at) >> 16 if at == layout.brush_count_at else count(at)
        base = w.take(n * record, align)
        arrays[name] = Array(base, n, record, w.last_mem)
        if name in ("brushsides", "nodes"):
            w.plane_mem.append({})
            users: list[int | None] = [None] * n
            for k in range(n):
                w.plane(name, k, w.u32(base + record * k), users)
            plane_of[name] = users
        elif name == "leafbrushnodes":
            # A node with brushes (count > 0) points to them; otherwise it has two children at
            # relative indices, and a count of -1 adds the node right after it (the brushes that
            # cross its split).
            for k in range(n):
                r = base + record * k
                brushes = struct.unpack_from(">h", d, r + 2)[0]
                if brushes > 0:
                    pointer = w.u32(r + 8)
                    if pointer == INLINE:
                        at = w.take(brushes * 2, 2)
                        leaf_nodes.append(list(struct.unpack_from(f">{brushes}H", d, at)))
                    else:
                        lists[k] = ((pointer - 1) & 0x0FFFFFFF, brushes)  # resolved below
                        leaf_nodes.append([])
                else:
                    first, second = struct.unpack_from(">HH", d, r + 16)
                    leaf_nodes.append((k + first, k + second) + ((k + 1,) if brushes < 0 else ()))
        elif name == "partitions":
            for k in range(n):
                r = base + record * k
                if w.u32(r + 4) == INLINE:
                    w.take(0x48)
                if w.u32(r + 8) == INLINE:
                    w.take(0x1C)
        elif name == "brushes":
            # A brush points to its sides; a side inlined here (not seen on CoD2) brings its plane.
            w.plane_mem.append({})
            sides: list[int | None] = [None] * n
            for k in range(n):
                if w.u32(base + record * k + 0x20) == INLINE:
                    side = w.take(8)
                    w.plane(name, k, w.u32(side), sides)
    clusters, per = count(layout.vis_counts_at[0]), count(layout.vis_counts_at[1])
    visibility = Array(w.take(clusters * per, 1), clusters, per)
    length = count(layout.entity_count_at)
    entities = Array(w.take(length, 1), length, 1)
    if not length or d[entities.offset] != ord("{") or d[entities.offset + length - 1] != 0:
        raise ValueError(
            "the walk does not end at the entity text: a layout this reader does not know"
        )
    c = Collision(arrays, w.planes, plane_of, visibility, entities)
    c.memory_constant = _array_constant(d, arrays, [offset for offset, _ in lists.values()])
    _resolve(w, plane_of, c.memory_constant)
    _resolve_arrays(d, c, leaf_nodes, lists)
    return c


def _refs(d: bytes, array: Array, at: int) -> list[int]:
    """The memory offsets the records' pointer at `at` refer to (-1 and 0 left out)."""
    words = (
        struct.unpack_from(">I", d, array.offset + array.record * k + at)[0]
        for k in range(array.count)
    )
    return [(p - 1) & 0x0FFFFFFF for p in words if p not in (0, INLINE)]


def _array_constant(d: bytes, arrays: dict[str, Array], list_refs: list[int]) -> int:
    """The memory offset of the walk's start. The partitions' lowest triangle pointer is the
    first triangle; the lowest border and leaf brush pointers must agree with it."""
    found = {}
    for target, refs in (
        ("triangles", _refs(d, arrays["partitions"], 4)),
        ("borders", _refs(d, arrays["partitions"], 8)),
        ("leafbrushes", list_refs),
    ):
        if refs:
            found[target] = min(refs) - arrays[target].memory
    if len(set(found.values())) > 1:
        raise ValueError(f"the arrays' memory constants disagree: {found}")
    return found.popitem()[1] if found else 0


def _index(c: Collision, target: str, offset: int, empty: bool = False) -> int:
    """The record a pointer lands on. A pointer of an empty range (`empty`) may point just past the
    array's end."""
    array = c.arrays[target]
    k, rest = divmod(offset - c.memory_constant - array.memory, array.record)
    if rest or not 0 <= k < array.count + empty:
        raise ValueError(f"a pointer to {target} lands outside it: {offset:#x}")
    return k


def _resolve_arrays(
    d: bytes, c: Collision, leaf_nodes: list, lists: dict[int, tuple[int, int]]
) -> None:
    lb = c.arrays["leafbrushes"]
    brushes = struct.unpack_from(f">{lb.count}H", d, lb.offset)
    for k, (offset, count) in lists.items():
        first = _index(c, "leafbrushes", offset)
        leaf_nodes[k] = list(brushes[first : first + count])
    c.leaf_brush_nodes = leaf_nodes
    b = c.arrays["brushes"]
    side = 0
    for k in range(b.count):
        count, pointer = struct.unpack_from(">II", d, b.offset + b.record * k + 0x1C)
        if count and pointer not in (0, INLINE):
            side = _index(c, "brushsides", (pointer - 1) & 0x0FFFFFFF)
        c.brush_first_side.append(side)
        side += count
    p = c.arrays["partitions"]
    for k in range(p.count):
        tris, borders, tri, border = struct.unpack_from(">BB2xII", d, p.offset + p.record * k)
        c.partition_refs.append(
            (
                _index(c, "triangles", (tri - 1) & 0x0FFFFFFF, not tris)
                if tri not in (0, INLINE)
                else 0,
                _index(c, "borders", (border - 1) & 0x0FFFFFFF, not borders)
                if border not in (0, INLINE)
                else 0,
            )
        )


def _resolve(w: _Walk, plane_of: dict[str, list[int | None]], constant: int) -> None:
    """Every block reference to the plane inlined at that memory offset. A reference must hit a
    plane exactly. Planes are 20 bytes apart, so a wrong constant 20 x k bytes away would still hit
    most of them: the constant comes from the arrays, never from the planes."""
    planes = {mem: k for region in w.plane_mem for mem, k in region.items()}
    for user, record, offset in w.pending:
        plane = planes.get(offset - constant)
        if plane is None:
            raise ValueError(f"a plane reference of {user}[{record}] hits no plane")
        if user in plane_of:
            plane_of[user][record] = plane
