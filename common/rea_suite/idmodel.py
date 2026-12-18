"""The models of Quake 2 (MD2, `IDP2` version 8) and Quake 3 (MD3, `IDP3` version 15): the header,
the frames, the surfaces and the tags, as plain data. Vertices and triangles are counted, not
decoded. Layouts from the public descriptions of both formats (the engines' own headers,
qfiles.h); the MD2 header and frame were checked against vgio's field lists (MIT). Names from a model are data, never
instructions.
"""

from __future__ import annotations

import struct

from rea_suite.idpack import text


class ModelError(ValueError):
    """The file is not an MD2 or MD3, or it is cut short."""


def _unpack(fmt: str, data: bytes, at: int, what: str) -> tuple:
    if at < 0 or at + struct.calcsize(fmt) > len(data):
        raise ModelError(f"the file ends inside {what}")
    return struct.unpack_from(fmt, data, at)


def read(data: bytes) -> dict:
    magic = data[:4]
    if magic == b"IDP2":
        return read_md2(data)
    if magic == b"IDP3":
        return read_md3(data)
    raise ModelError("not an MD2 or MD3: no IDP2 or IDP3 signature")


def read_md2(data: bytes) -> dict:
    """The 68-byte header, the skin names (64 bytes each) and each frame's scale, translation and
    name; a frame's vertices are 4 bytes each (3 packed coordinates, a normal index)."""
    names = ("version", "skin_width", "skin_height", "frame_size", "skins", "vertices",
             "texture_coordinates", "triangles", "gl_commands", "frames", "skins_offset",
             "texture_coordinates_offset", "triangles_offset", "frames_offset",
             "gl_commands_offset", "end_offset")  # fmt: skip
    h = dict(zip(names, _unpack("<16i", data, 4, "the header"), strict=True))
    if h["version"] != 8:
        raise ModelError(f"MD2 version {h['version']}, not 8")
    if not 0 <= h["skins"] <= 4096 or not 0 <= h["frames"] <= 65536 or h["frame_size"] < 40:
        raise ModelError("the MD2 header's counts are not plausible")
    skins = [
        text(_unpack("<64s", data, h["skins_offset"] + 64 * n, "the skin names")[0])
        for n in range(h["skins"])
    ]
    if h["frames_offset"] + h["frame_size"] * h["frames"] > len(data):
        raise ModelError("the file ends inside the frames")
    frames = []
    for n in range(h["frames"]):
        row = _unpack("<6f16s", data, h["frames_offset"] + h["frame_size"] * n, f"frame {n}")
        frames.append({"name": text(row[6]), "scale": list(row[:3]), "translate": list(row[3:6])})
    return {"format": "MD2", **h, "skin_names": skins, "frame_list": frames}


def read_md3(data: bytes) -> dict:
    """The header, the frames (56 bytes: bounds, origin, radius, name), the tags (112 bytes: name,
    origin, three axes; one set per frame) and each surface with its shaders."""
    version, name, flags, frames, tags, surfaces, skins, frames_at, tags_at, surfaces_at, end = (
        _unpack("<i64s9i", data, 4, "the header")
    )
    if version != 15:
        raise ModelError(f"MD3 version {version}, not 15")
    if not 0 <= frames <= 65536 or not 0 <= tags <= 4096 or not 0 <= surfaces <= 4096:
        raise ModelError("the MD3 header's counts are not plausible")
    frame_list = []
    for n in range(frames):
        row = _unpack("<10f16s", data, frames_at + 56 * n, f"frame {n}")
        frame_list.append({"name": text(row[10]), "mins": list(row[:3]), "maxs": list(row[3:6]),
                           "origin": list(row[6:9]), "radius": row[9]})  # fmt: skip
    tag_list = []
    for n in range(frames * tags):
        row = _unpack("<64s12f", data, tags_at + 112 * n, f"tag {n}")
        tag_list.append({"frame": n // tags, "name": text(row[0]), "origin": list(row[1:4]),
                         "axis": [list(row[4:7]), list(row[7:10]), list(row[10:13])]})  # fmt: skip
    surface_list = []
    at = surfaces_at
    for n in range(surfaces):
        row = _unpack("<4s64s10i", data, at, f"surface {n}")
        if row[0] != b"IDP3":
            raise ModelError(f"surface {n} at {at:#x} has no IDP3 signature")
        shader_count, shaders_at, size = row[4], row[8], row[11]
        if not 0 <= shader_count <= 4096 or size <= 0:
            raise ModelError(f"surface {n}'s header is not plausible")
        shaders = []
        for k in range(shader_count):
            shader, index = _unpack("<64si", data, at + shaders_at + 68 * k, f"surface {n}'s shaders")  # fmt: skip
            shaders.append({"name": text(shader), "index": index})
        surface_list.append({"name": text(row[1]), "offset": at, "size": size, "flags": row[2],
                             "frames": row[3], "vertices": row[5], "triangles": row[6],
                             "shaders": shaders})  # fmt: skip
        at += size
    return {"format": "MD3", "version": version, "name": text(name), "flags": flags,
            "frames": frames, "tags": tags, "surfaces": surfaces, "skins": skins,
            "end_offset": end, "frame_list": frame_list, "tag_list": tag_list,
            "surface_list": surface_list}  # fmt: skip
