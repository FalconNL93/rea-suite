"""A zone loaded by the Xbox 360 title's own loader code, run in xenon's interpreter: every asset as
the game has it in memory after the load, without a reader per asset type.

  load(image, zone, layout) -> Loaded      image: ppc.load() of the title's executable
  Loaded.assets                            [(type, address)], in the zone's order
  Loaded.memory                            xenon.Memory holding the four blocks and the assets
  Loaded.stream_offset(address)            where in the zone the bytes at `address` came from

The loader is the zone's asset list function. It reads the stream through one function (a hook
copies from the zone instead) and resolves pointers through a table of block bases. Each block gets
its own 256 MiB region. A few functions it calls do work for the GPU, the script system or the
asset pools that the loaded data does not need; the layout names them, and they return 0.

Checked on Call of Duty 2 (default_mp.xex, 2026-12-09): mp_carentan's zone runs to its end (21.1
million instructions, about 50 s), its 2455 assets are listed, and the collision world's arrays sit
at the stream offsets iwcollision reads them from. The game's own error print reports 38 effects
it cannot add (its effect pool has no free entry, since the pools start empty here); the other
assets are not affected.
"""

from __future__ import annotations

import bisect
import hashlib
from collections import Counter
from dataclasses import dataclass, field

from rea_suite import ppc, xenon
from rea_suite.iwzone import Zone

BLOCK_SPAN = 0x10000000
BLOCK_BASE = 0x10000000  # block k at BLOCK_BASE + k * BLOCK_SPAN
BASE_TABLE = 0x50000000  # the {base, size} table the pointer decoder reads
STACK = 0x70F00000


@dataclass(frozen=True)
class LoadLayout:
    code_sha256: str  # of the image's .text: the addresses below hold only for this build
    list_loader: int  # loads the zone header, its string lists and every asset
    list_pointer: int  # the global the list loader reads its destination from
    stream_read: int  # (destination, size)
    add_asset: int  # (type, header) -> header: the asset as registered
    copy: int  # memcpy(destination, source, size), run natively for speed
    error_print: int  # (level, format, argument...)
    no_ops: tuple[int, ...]  # a lock that waits for another thread
    skipped: tuple[int, ...]  # return 0 at once
    cursor: int  # the current stream position in memory
    block_cursors: int  # one cursor per block
    current_block: int
    block_table: int  # points to {base, size} per block
    blocks: int


LOAD_LAYOUTS: dict[str, LoadLayout] = {
    "cod2": LoadLayout(
        code_sha256="808985e32c94f9add3f00ad927faaf48031ccf45a044468aa0f67137e1babda3",
        list_loader=0x8240AB60,
        list_pointer=0x8353A994,
        stream_read=0x8240B000,
        add_asset=0x823EBD00,
        copy=0x822B5A40,
        error_print=0x82366AD0,
        no_ops=(0x823EA048,),  # the asset pool's spin lock
        skipped=(
            0x82199400,  # a vertex buffer's GPU header
            0x82199468,  # an index buffer's GPU header
            0x82199AF0,  # a buffer's GPU address
            0x823B3F20,  # a texture's registration
            0x8234BB80,  # a script string's interning
            0x823AFC60,
            0x823AFD30,  # registrations after a load
            0x823EC370,  # an asset pool entry's release
            0x82478F88,  # an event
        ),
        cursor=0x8353AC5C,
        block_cursors=0x8353AC60,
        current_block=0x8353AC6C,
        block_table=0x8353AC58,
        blocks=4,
    ),
}


@dataclass
class Loaded:
    memory: xenon.Memory
    assets: list[tuple[int, int]]
    reads: list[tuple[int, int, int]]  # (destination, stream offset, size), sorted by destination
    stream_end: int
    instructions: int
    errors: Counter = field(default_factory=Counter)  # (format, first argument) -> times

    def stream_offset(self, address: int) -> int | None:
        k = bisect.bisect_right(self.reads, (address, 1 << 62, 0)) - 1
        if k >= 0:
            dest, offset, size = self.reads[k]
            if dest <= address < dest + size:
                return offset + address - dest
        return None


def check_image(image: ppc.Image, layout: LoadLayout) -> None:
    if ".text" not in image.sections:
        raise ValueError("the image has no .text section")
    address, size = image.sections[".text"]
    start = address - image.base
    digest = hashlib.sha256(image.data[start : start + size]).hexdigest()
    if digest != layout.code_sha256:
        raise ValueError(f"the image's code is not the build this layout is for (.text {digest})")


def load(image: ppc.Image, zone: Zone, layout: LoadLayout, limit: int = 100_000_000) -> Loaded:
    check_image(image, layout)
    mem = xenon.Memory()
    mem.write(image.base, image.data)
    cpu = xenon.CPU(mem)
    for k in range(layout.blocks):
        base = BLOCK_BASE + k * BLOCK_SPAN
        mem.w32(layout.block_cursors + 4 * k, base)
        mem.w32(BASE_TABLE + 8 * k, base)
        mem.w32(BASE_TABLE + 8 * k + 4, BLOCK_SPAN - 1)
    mem.w32(layout.block_table, BASE_TABLE)
    mem.w32(layout.current_block, 0)
    mem.w32(layout.cursor, BLOCK_BASE)
    mem.w32(layout.list_pointer, BLOCK_BASE)

    reads: list[tuple[int, int, int]] = []
    errors: Counter = Counter()
    position = 0

    def read(c: xenon.CPU) -> None:
        nonlocal position
        dest, size = c.r[3] & xenon.M32, c.r[4] & xenon.M32
        if position + size > len(zone.d):
            raise xenon.Stop(f"a read of {size:#x} bytes at {position:#x} passes the zone's end")
        mem.write(dest, zone.d[position : position + size])
        if size:
            reads.append((dest, position, size))
        position += size

    def add_asset(c: xenon.CPU) -> None:
        c.r[3] = c.r[4]

    def copy(c: xenon.CPU) -> None:
        mem.write(c.r[3], mem.read(c.r[4], c.r[5] & xenon.M32))

    def error(c: xenon.CPU) -> None:
        text = mem.cstring(c.r[4])
        errors[(text, mem.cstring(c.r[5]) if "%s" in text else "")] += 1

    def zero(c: xenon.CPU) -> None:
        c.r[3] = 0

    cpu.hooks.update({layout.stream_read: read, layout.add_asset: add_asset, layout.copy: copy})
    cpu.hooks[layout.error_print] = error
    for a in layout.no_ops:
        cpu.hooks[a] = lambda c: None
    for a in layout.skipped:
        cpu.hooks[a] = zero
    cpu.r[1] = STACK
    cpu.r[3] = 1
    cpu.call(layout.list_loader, limit)
    if position != len(zone.d):
        raise ValueError(
            f"the loader stopped at {position:#x} of the zone's {len(zone.d):#x} bytes"
        )
    count, array = mem.u32(BLOCK_BASE + 0x10), mem.u32(BLOCK_BASE + 0x14)
    assets = [(mem.u32(array + 8 * k), mem.u32(array + 8 * k + 4)) for k in range(count)]
    return Loaded(mem, assets, sorted(reads), position, cpu.count, errors)
