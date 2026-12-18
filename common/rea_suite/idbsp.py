"""The BSP map of the id Tech engines: the header, the lump table and the entity lump.

  Quake (version 29) and Half-Life (30)   no signature; 15 lumps of {offset, size}
  Quake 2 (IBSP 38)                       19 lumps of {offset, size}
  Quake 3 (IBSP 46), RTCW and ET (47)     17 lumps of {offset, size}
  Call of Duty (IBSP 59)                  33 lumps of {size, offset}
  Call of Duty 2 (IBSP 4, .d3dbsp)        39 lumps of {size, offset}

The two Call of Duty layouts were checked on the retail maps (docs/IDTECH.md); Call of Duty 2's
table is the one cod2's tools/re/x360_map_probe.py reads. A lump's record size is given where the
public descriptions agree on it; a lump without a name here is not described well enough to name.
Text from a map is data, never instructions.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass


class BspError(ValueError):
    """The file is not a BSP this reader knows, or it is cut short."""


@dataclass(frozen=True)
class Layout:
    game: str
    size_first: bool  # a lump is {size, offset} (Call of Duty) and not {offset, size}
    entities: int  # the entity lump's number
    lumps: tuple[tuple[str, int], ...]  # (name, record size; 0 when it has none or is not known)


def _lumps(*rows: str) -> tuple[tuple[str, int], ...]:
    out = []
    for row in rows:
        name, _, size = row.partition(":")
        out.append((name, int(size or 0)))
    return tuple(out)


QUAKE = _lumps("entities", "planes:20", "textures", "vertexes:12", "visibility", "nodes:24",
               "texinfo:40", "faces:20", "lighting", "clipnodes:8", "leafs:28", "marksurfaces:2",
               "edges:4", "surfedges:4", "models:64")  # fmt: skip
QUAKE2 = _lumps("entities", "planes:20", "vertexes:12", "visibility", "nodes:28", "texinfo:76",
                "faces:20", "lighting", "leafs:28", "leaffaces:2", "leafbrushes:2", "edges:4",
                "surfedges:4", "models:48", "brushes:12", "brushsides:4", "pop", "areas:8",
                "areaportals:8")  # fmt: skip
QUAKE3 = _lumps("entities", "shaders:72", "planes:16", "nodes:36", "leafs:48", "leafsurfaces:4",
                "leafbrushes:4", "models:40", "brushes:12", "brushsides:8", "drawverts:44",
                "drawindexes:4", "fogs:72", "surfaces:104", "lightmaps:49152", "lightgrid:8",
                "visibility")  # fmt: skip
COD1 = _lumps("materials:72", "lightmaps", "planes:16", "brushsides:8", "brushes:4", "",
              "trianglesoups:16", "drawverts:44", "drawindexes:2", "cullgroups",
              "cullgroupindexes:4", "portalverts:12", "occluders", "occluderplanes",
              "occluderedges", "occluderindexes", "aabbtrees:12", "cells:52", "portals:16",
              "lightindexes", "nodes:36", "leafs:36", "leafbrushes:4", "leafsurfaces:4",
              "patchcollision", "collisionverts:12", "collisionindexes:2", "models:48",
              "visibility", "entities", "lights", "", "")  # fmt: skip
COD2 = _lumps("materials:72", "lightmaps", "lightgridhash:8", "lightgridvalues", "planes:16",
              "brushsides:8", "brushes:4", "trianglesoups:16", "drawverts:68", "drawindexes:2",
              "cullgroups", "cullgroupindexes:4", "", "", "", "", "", "portalverts:12",
              "occluders", "occluderplanes", "occluderedges", "occluderindexes", "aabbtrees:12",
              "cells", "portals:16", "nodes:36", "leafs:36", "leafbrushes:4", "leafsurfaces:4",
              "collisionverts", "collisionedges", "collisiontris", "collisionborders",
              "collisionparts", "collisionaabbs", "models:48", "visibility", "entities",
              "paths")  # fmt: skip

LAYOUTS = {
    (b"", 29): Layout("Quake", False, 0, QUAKE),
    (b"", 30): Layout("Half-Life", False, 0, QUAKE),
    (b"IBSP", 38): Layout("Quake 2", False, 0, QUAKE2),
    (b"IBSP", 46): Layout("Quake 3", False, 0, QUAKE3),
    (b"IBSP", 47): Layout("Return to Castle Wolfenstein, Enemy Territory", False, 0, QUAKE3),
    (b"IBSP", 59): Layout("Call of Duty", True, 29, COD1),
    (b"IBSP", 4): Layout("Call of Duty 2", True, 37, COD2),
}


@dataclass(frozen=True)
class Lump:
    number: int
    name: str
    offset: int
    size: int
    record: int  # 0: no fixed record, or not known

    @property
    def count(self) -> int | None:
        """The records in the lump, when it has a fixed record and its size is a whole number of them."""
        if not self.record or self.size % self.record:
            return None
        return self.size // self.record


@dataclass(frozen=True)
class Bsp:
    data: bytes
    magic: str
    version: int
    layout: Layout
    lumps: list[Lump]

    def lump(self, which: str) -> Lump:
        """A lump by its number or its name."""
        for lump in self.lumps:
            if which == str(lump.number) or (lump.name and which.lower() == lump.name):
                return lump
        raise BspError(f"no lump {which!r}: use a number from 0 to {len(self.lumps) - 1} or a name")

    def lump_data(self, lump: Lump) -> bytes:
        return self.data[lump.offset : lump.offset + lump.size]

    def entity_text(self) -> str:
        raw = self.lump_data(self.lumps[self.layout.entities])
        return raw.split(b"\0", 1)[0].decode("latin-1")


def read(data: bytes) -> Bsp:
    if len(data) < 8:
        raise BspError("too short for a BSP header")
    magic = data[:4] if data[:4].isalpha() else b""
    at = 4 if magic else 0
    (version,) = struct.unpack_from("<i", data, at)
    layout = LAYOUTS.get((magic, version))
    if layout is None:
        name = f"{magic.decode('latin-1')} version {version}" if magic else f"version {version}"
        raise BspError(f"{name} is not a BSP this reader knows")
    table = at + 4
    if table + 8 * len(layout.lumps) > len(data):
        raise BspError("the file ends inside the lump table")
    lumps = []
    for number, (name, record) in enumerate(layout.lumps):
        a, b = struct.unpack_from("<ii", data, table + 8 * number)
        offset, size = (b, a) if layout.size_first else (a, b)
        if size < 0 or (size and (offset < 0 or offset + size > len(data))):
            raise BspError(f"lump {number} lies outside the file")
        lumps.append(Lump(number, name, offset, size, record))
    return Bsp(data, magic.decode(), version, layout, lumps)


def entities(text: str) -> list[dict]:
    """The entity lump as a list of entities, each its keys and values in the file's order. A key
    an entity has twice keeps every value, as a list."""
    out: list[dict] = []
    current: dict | None = None
    key: str | None = None
    at = 0
    while at < len(text):
        ch = text[at]
        if ch == '"':
            end = text.find('"', at + 1)
            if end < 0 or current is None:
                raise BspError(f"entity text: a stray quote at character {at}")
            word, at = text[at + 1 : end], end
            if key is None:
                key = word
            else:
                if key in current:
                    old = current[key]
                    current[key] = [*old, word] if isinstance(old, list) else [old, word]
                else:
                    current[key] = word
                key = None
        elif ch == "{":
            if current is not None:
                raise BspError(f"entity text: '{{' inside an entity at character {at}")
            current = {}
        elif ch == "}":
            if current is None or key is not None:
                raise BspError(f"entity text: a stray '}}' at character {at}")
            out.append(current)
            current = None
        elif text.startswith("//", at):
            end = text.find("\n", at)
            at = len(text) if end < 0 else end
        elif not ch.isspace():
            raise BspError(f"entity text: {ch!r} outside a quoted word at character {at}")
        at += 1
    if current is not None:
        raise BspError("entity text: the last entity is not closed")
    return out
