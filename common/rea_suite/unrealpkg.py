"""Unreal Engine packages, from the first engine to the third (.u, .utx, .uax, .usx, .ukx, .unr,
.ut2, .rsm; .upk, .umap, cooked .xxx): the summary, the compressed chunks, and the name, import
and export tables, from the file alone.

  read(data) -> Package              a package of either byte order, decompressed when needed
  decompress(data) -> bytes          the plain package (no chunks) a compressed one unpacks to

A package starts with the tag 0x9E2A83C1. Its byte order is the file's: little-endian on the PC,
big-endian on the Xbox 360 and PlayStation 3. Then the file version (16 bits) and the licensee
version (16 bits). The file version decides the layout of everything else:

  61 to 99      Unreal Engine 1 (Unreal: 61 to 68; Unreal Tournament: 68, 69)
  100 to 177    Unreal Engine 2 and 2.5 (Splinter Cell: 100; Rainbow Six 3 Raven Shield and
                Postal 2: 118; Unreal Tournament 2003: 119, 120; Unreal Tournament 2004: 128)
  178 to 420    early Unreal Engine 3: not read (the members change from build to build)
  421 and up    Unreal Engine 3

Versions below 178 (`Summary.compact`):
- the summary is the package flags, the count and offset of the names, the exports and the
  imports, then the GUID and the generations (export count, name count). Before version 68 the
  count and offset of the heritage table stand there: a list of GUIDs, the last one the package's;
- a number in a table is a compact index (FCompactIndex), one to five bytes: the first byte has
  the sign (0x80), a "more" bit (0x40) and six bits of the value; the next three have a "more" bit
  (0x80) and seven bits; the fifth has eight bits. The low bits come first;
- a name is its string and 32 bits of flags. The string ends at a NUL before version 64; from 64
  on it has its length first (a compact index that counts the NUL, negative for UTF-16);
- an import is its class's package and class (names), its outer (32 bits) and its name. An export
  is its class and super class (object indexes), its outer (32 bits), its name, 32 bits of object
  flags, its size, and its offset only when the size is not 0. A name in a table is one compact
  index, with no number;
- nothing is compressed. A game that packs or encrypts its packages does it in its own way:
  the tables then lie past the end of the file, and `read` says so.

Version 421 and up, each member from the engine version that added it:
- the size of the header, the folder name (a string: a length with the NUL, then the characters;
  a negative length counts UTF-16 characters), the package flags;
- the count and offset of the names, the exports and the imports, the offset of the depends table
  (415), the import and export GUID offset and counts (623), the thumbnail table offset (584);
- the GUID, the generations (export count, name count, net object count from 322 on);
- the engine version (245), the cooker version (277);
- the compression flags and the chunk table (334): per chunk the offset and size in the plain
  package and the offset and size in the file;
- the package source (482), the additional packages to cook (516), the texture allocations (767).

A chunk in the file is a second tag, the block size (128 KiB), the compressed and the plain size,
then one (compressed size, plain size) pair per block and the blocks. A fully compressed package is
one such chunk as the whole file, with no flag that names the compressor. A block is zlib (flag 1),
LZO1X (flag 2) or LZX (flag 4): the Xbox 360's XMemCompress stream, LZX with a 128 KiB window in
frames, each led by its compressed size (16 bits, big-endian), or by 0xFF, the plain size and the
compressed size when the frame is not 32 KiB.

There a name is a string and 64 bits of flags. An import is its class's package and class (names),
its outer (an object index) and its name. An export is its class, super class and outer (object
indexes), its name, its archetype (220), 64 bits of object flags, the size and offset of its data,
a component map (before 543), the export flags (247), the net object counts and the package GUID
(322) and the package flags (475). A name in a table is an index into the names and a number:
number n > 0 reads `Name_<n - 1>`.

In every version an object index is 0 for none, n > 0 for export n - 1, n < 0 for import -n - 1.

The facts come from public descriptions of the format (the package layout as the Unreal wiki and
the readers UE Viewer and UELib, both MIT, document it). The version that adds or ends a member is
as UELib names it (github.com/EliotVU/Unreal-Library, src/Branch/PackageObjectLegacyVersion.cs,
read 2026-12-18): the heritage table to 67, name strings with a length from 64, compact indexes
to 177. Checked on synthetic packages (test_unrealpkg.py) and on Silent Hill: Downpour's Xbox 360
packages (version 756, LZX); the other versions' members are as described, not yet read from a
real file.
"""

from __future__ import annotations

import struct
import zlib
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field

from rea_suite import lzo1x, lzx

__all__ = ["Chunk", "Export", "Import", "Package", "Summary", "UnrealError", "decompress", "read"]

TAG = 0x9E2A83C1
MIN_VERSION = 61  # the oldest version the public descriptions cover
COMPACT_BELOW = 178  # Unreal Engine 1 and 2: compact indexes, the short summary
UE3_FROM = 421  # the versions between are early Unreal Engine 3 builds, not read
HERITAGE_BELOW = 68  # a heritage table where later versions have the GUID and the generations
NAME_LENGTH_FROM = 64  # before: a name's string ends at a NUL, with no length
COMPRESSION = {1: "zlib", 2: "lzo", 4: "lzx"}
COMPRESSION_BIAS = 0x30  # "bias memory" and "bias speed": hints to the cooker, not a format
PKG_STORE_COMPRESSED = 0x02000000
RF_HAS_STACK = 0x0200000000000000  # an export's flags, 64 bits in Unreal Engine 3
RF_HAS_STACK_32 = 0x02000000  # and 32 bits before
LZX_WINDOW_BITS = 17
LZX_FRAME = 0x8000
MAX_PLAIN = 1 << 31
PARALLEL_FROM = 16  # blocks; fewer are not worth the worker processes


class UnrealError(ValueError):
    pass


class Reader:
    """A cursor over bytes of one byte order; reading past the end is an UnrealError."""

    def __init__(self, data: bytes, order: str, at: int = 0, compact: bool = False):
        self.data, self.order, self.at, self.compact = data, order, at, compact

    def unpack(self, fmt: str) -> tuple:
        size = struct.calcsize(fmt)
        if self.at < 0 or self.at + size > len(self.data):
            raise UnrealError(
                f"the data ends at {len(self.data):#x}, inside a field at {self.at:#x}"
            )
        values = struct.unpack_from(self.order + fmt, self.data, self.at)
        self.at += size
        return values

    def u32(self) -> int:
        return self.unpack("I")[0]

    def i32(self) -> int:
        return self.unpack("i")[0]

    def u64(self) -> int:
        return self.unpack("Q")[0]

    def index(self) -> int:
        """A number in a table or a value: a compact index in Unreal Engine 1 and 2, else 32 bits."""
        if not self.compact:
            return self.i32()
        first = self.bytes(1)[0]
        value, shift, more = first & 0x3F, 6, first & 0x40
        while more and shift < 34:
            byte = self.bytes(1)[0]
            more = byte & 0x80 if shift < 27 else 0  # the fifth byte has eight bits of the value
            value |= (byte & 0x7F if shift < 27 else byte) << shift
            shift += 7
        return -value if first & 0x80 else value

    def cstring(self) -> str:
        """Characters to a NUL."""
        end = self.data.find(b"\0", self.at)
        if end < 0 or end - self.at > 1 << 20:
            raise UnrealError(f"a string at {self.at:#x} has no end")
        self.at, start = end + 1, self.at
        return self.data[start:end].decode("latin-1")

    def bytes(self, size: int) -> bytes:
        if size < 0 or self.at + size > len(self.data):
            raise UnrealError(f"{size} bytes at {self.at:#x} pass the end of the data")
        self.at += size
        return self.data[self.at - size : self.at]

    def string(self) -> str:
        """An FString: a length that counts the NUL; negative for UTF-16."""
        at = self.at
        length = self.index()
        if length == 0:
            return ""
        if abs(length) > 1 << 20:
            raise UnrealError(f"a string of {length} characters at {at:#x}")
        if length > 0:
            return self.bytes(length).rstrip(b"\0").decode("latin-1")
        encoding = "utf-16-le" if self.order == "<" else "utf-16-be"
        return self.bytes(-length * 2).decode(encoding, "replace").rstrip("\0")


@dataclass
class Chunk:
    offset: int  # in the plain package
    size: int
    file_offset: int
    file_size: int


@dataclass
class Summary:
    order: str  # "<" or ">"
    version: int
    licensee: int
    header_size: int
    folder: str
    flags: int
    name_count: int
    name_offset: int
    export_count: int
    export_offset: int
    import_count: int
    import_offset: int
    depends_offset: int = 0
    guid: bytes = b""
    generations: list[tuple[int, int, int]] = field(default_factory=list)
    engine_version: int = 0
    cooker_version: int = 0
    compression: int = 0
    chunks: list[Chunk] = field(default_factory=list)
    package_source: int = 0
    additional_packages: list[str] = field(default_factory=list)
    compression_at: int = 0  # where the compression flags lie
    chunks_end: int = 0  # the first byte after the chunk table
    end: int = 0  # the first byte after the summary

    @property
    def byte_order(self) -> str:
        return "little" if self.order == "<" else "big"

    @property
    def compact(self) -> bool:
        """Unreal Engine 1 and 2: compact indexes, names without a number, 32-bit flags."""
        return self.version < COMPACT_BELOW

    @property
    def engine(self) -> str:
        """The engine generation the file version belongs to: "1", "2 or 2.5" or "3"."""
        if self.version < 100:
            return "1"
        return "2 or 2.5" if self.compact else "3"

    @property
    def compression_name(self) -> str:
        kind = self.compression & ~COMPRESSION_BIAS
        return COMPRESSION.get(kind, f"unknown ({kind:#x})") if kind else "none"


@dataclass
class Import:
    class_package: str
    class_name: str
    outer: int
    name: str


@dataclass
class Export:
    class_index: int
    super_index: int
    outer: int
    name: str
    archetype: int
    flags: int
    size: int
    offset: int
    export_flags: int = 0


def byte_order(data: bytes) -> str:
    if len(data) >= 4:
        for order in "<>":
            if struct.unpack_from(order + "I", data)[0] == TAG:
                return order
    raise UnrealError("no Unreal package: the tag 0x9E2A83C1 is not at the start")


def read_summary(data: bytes) -> Summary:
    r = Reader(data, byte_order(data), 4)
    packed = r.u32()
    version, licensee = packed & 0xFFFF, packed >> 16
    if version < MIN_VERSION:
        raise UnrealError(f"package version {version}: this reader starts at {MIN_VERSION}")
    if version < COMPACT_BELOW:
        return _read_compact_summary(r, version, licensee)
    if version < UE3_FROM:
        raise UnrealError(
            f"package version {version}: an early Unreal Engine 3 build, between the versions "
            f"this reader knows (to {COMPACT_BELOW - 1}, and from {UE3_FROM})"
        )
    s = Summary(r.order, version, licensee, r.i32(), r.string(), r.u32(), *r.unpack("6i"))
    s.depends_offset = r.i32()
    if version >= 623:
        r.unpack("3i")  # import and export GUIDs: offset and counts
    if version >= 584:
        r.i32()  # thumbnail table
    s.guid = r.bytes(16)
    for _ in range(_count(r, 12)):
        s.generations.append(r.unpack("3i"))
    s.engine_version, s.cooker_version = r.unpack("2i")
    s.compression_at = r.at
    s.compression = r.u32()
    for _ in range(_count(r, 16)):
        s.chunks.append(Chunk(*r.unpack("4i")))
    s.chunks_end = r.at
    if version >= 482:
        s.package_source = r.u32()
    if version >= 516:
        s.additional_packages = [r.string() for _ in range(_count(r, 4))]
    if version >= 767:
        for _ in range(_count(r, 24)):  # texture allocations, each with its export indexes
            r.unpack("5i")
            r.bytes(4 * _count(r, 4))
    s.end = r.at
    return s


def _read_compact_summary(r: Reader, version: int, licensee: int) -> Summary:
    """The summary of Unreal Engine 1 and 2: no header size, no folder, nothing compressed."""
    s = Summary(r.order, version, licensee, 0, "", r.u32(), *r.unpack("6i"))
    if version < HERITAGE_BELOW:
        count, offset = r.unpack("2i")
        if count < 0 or offset < 0 or offset + 16 * count > len(r.data):
            raise UnrealError(
                f"a heritage table of {count} GUIDs at {offset:#x} is not in the file"
            )
        s.guid = r.data[offset + 16 * (count - 1) : offset + 16 * count]
    else:
        s.guid = r.bytes(16)
        for _ in range(_count(r, 8)):
            s.generations.append((*r.unpack("2i"), 0))
    s.end = r.at
    return s


def _count(r: Reader, item_size: int) -> int:
    """An array's count, refused when its items cannot fit in the rest of the data."""
    count = r.i32()
    if count < 0 or count * item_size > len(r.data) - r.at:
        raise UnrealError(f"an array of {count} items at {r.at - 4:#x} does not fit in the data")
    return count


# --- compression ---------------------------------------------------------------------------------


def lzx_block(raw: bytes, size: int) -> bytes:
    """An XMemCompress stream: the frames' LZX data joined, then decoded as one stream."""
    stream, at, total = bytearray(), 0, 0
    while total < size:
        if at + 2 > len(raw):
            raise UnrealError("an LZX block ends before its frames give the plain size")
        plain = LZX_FRAME
        if raw[at] == 0xFF:
            plain, packed = struct.unpack_from(">HH", raw + b"\0\0\0", at + 1)
            at += 5
        else:
            packed = struct.unpack_from(">H", raw, at)[0]
            at += 2
        if packed == 0 or plain == 0:
            raise UnrealError("an LZX block has an empty frame")
        stream += raw[at : at + packed]
        at += packed
        total += plain
    return lzx.decompress(bytes(stream), LZX_WINDOW_BITS, size)


def unpack_block(kind: str, raw: bytes, size: int) -> bytes:
    """One block of `size` plain bytes; every decoder's refusal is an UnrealError."""
    try:
        if kind == "zlib":
            out = zlib.decompress(raw)
        elif kind == "lzo":
            out = lzo1x.unpack(raw, size)
        elif kind == "lzx":
            out = lzx_block(raw, size)
        else:
            raise UnrealError(f"compression {kind}: not one of zlib, lzo, lzx")
    except (zlib.error, ValueError) as exc:
        if isinstance(exc, UnrealError):
            raise
        raise UnrealError(f"a {kind} block does not unpack: {exc}") from exc
    if len(out) != size:
        raise UnrealError(f"a {kind} block unpacks to {len(out)} bytes, not {size}")
    return out


def chunk_blocks(data: bytes, order: str, at: int) -> tuple[list[tuple[bytes, int]], int]:
    """The blocks of the chunk at `at`, each (compressed bytes, plain size), and the plain size."""
    r = Reader(data, order, at)
    tag, block_size, packed, plain = r.unpack("4I")
    if tag != TAG or block_size == 0 or plain > MAX_PLAIN:
        raise UnrealError(f"no compressed chunk at {at:#x}")
    count = -(-plain // block_size)
    if count * 8 > len(data) - r.at:
        raise UnrealError(f"the chunk at {at:#x} names {count} blocks, more than the file holds")
    sizes = [r.unpack("2I") for _ in range(count)]
    if sum(p for p, _ in sizes) != packed or sum(u for _, u in sizes) != plain:
        raise UnrealError(f"the block sizes of the chunk at {at:#x} do not add up to its own")
    return [(r.bytes(p), u) for p, u in sizes], plain


def unpack_blocks(kind: str, blocks: list[tuple[bytes, int]], jobs: int | None = None) -> bytes:
    """The blocks decoded and joined. Blocks do not depend on each other, so many of them are
    decoded in worker processes (the LZX decoder is pure Python)."""
    if len(blocks) < PARALLEL_FROM or jobs == 1:
        return b"".join(unpack_block(kind, raw, size) for raw, size in blocks)
    with ProcessPoolExecutor(max_workers=jobs) as pool:
        raws, sizes = zip(*blocks, strict=True)
        return b"".join(pool.map(unpack_block, [kind] * len(blocks), raws, sizes, chunksize=4))


def is_fully_compressed(data: bytes) -> bool:
    """A whole file that is one chunk: after the tag comes the block size, where a package has its
    version (a block size's low 16 bits are 0, never a version)."""
    order = byte_order(data)
    return len(data) >= 16 and struct.unpack_from(order + "I", data, 4)[0] & 0xFFFF == 0


def unpack_whole(data: bytes, compression: str | None, jobs: int | None) -> tuple[bytes, str]:
    """A fully compressed package's bytes and the compressor that read it. Nothing in the file
    names it: the Xbox 360 uses LZX and the PC LZO, so each is tried, the likely one first."""
    order = byte_order(data)
    blocks, _ = chunk_blocks(data, order, 0)
    kinds = [compression] if compression else (["lzx", "zlib", "lzo"] if order == ">" else ["lzo", "zlib", "lzx"])  # fmt: skip
    for kind in kinds:
        try:
            unpack_block(kind, *blocks[0])
        except UnrealError:
            continue
        return unpack_blocks(kind, blocks, jobs), kind
    raise UnrealError("a fully compressed package that is not " + ", ".join(kinds))


def decompress(data: bytes, compression: str | None = None, jobs: int | None = None) -> bytes:
    """The plain package: a fully compressed file unpacked, then the chunks of the package itself.
    A plain package comes back as it is."""
    if is_fully_compressed(data):
        data, _ = unpack_whole(data, compression, jobs)
    s = read_summary(data)
    if not s.chunks:
        return data
    kind = compression or s.compression_name
    if kind not in COMPRESSION.values():
        raise UnrealError(f"compression {kind}: not one of zlib, lzo, lzx")
    first = min(c.offset for c in s.chunks)
    header = bytearray(data[: s.compression_at]) + bytes(8) + data[s.chunks_end : s.end]
    if len(header) > first:
        raise UnrealError("the summary is larger than the offset of the first chunk")
    flags_at = 12 + 4 + _folder_bytes(data, s.order)
    struct.pack_into(s.order + "I", header, flags_at, s.flags & ~PKG_STORE_COMPRESSED)
    out = bytearray(max(c.offset + c.size for c in s.chunks))
    out[: len(header)] = header
    blocks, spans = [], []
    for c in s.chunks:
        chunk, plain = chunk_blocks(data, s.order, c.file_offset)
        if plain != c.size:
            raise UnrealError(f"the chunk at {c.file_offset:#x} holds {plain} bytes, not {c.size}")
        blocks += chunk
        spans.append((c.offset, c.size))
    plain_bytes = unpack_blocks(kind, blocks, jobs)
    at = 0
    for offset, size in spans:
        out[offset : offset + size] = plain_bytes[at : at + size]
        at += size
    return bytes(out)


def _folder_bytes(data: bytes, order: str) -> int:
    length = struct.unpack_from(order + "i", data, 12)[0]
    return length if length >= 0 else -length * 2


# --- the tables ----------------------------------------------------------------------------------


@dataclass
class Package:
    """A plain package: `data` holds every offset the tables name."""

    data: bytes
    summary: Summary
    names: list[str]
    name_flags: list[int]
    imports: list[Import]
    exports: list[Export]
    compressed: str = "none"  # how the file was stored: none, zlib, lzo, lzx, "fully lzx", ...

    def reader(self, at: int = 0, data: bytes | None = None) -> Reader:
        """A reader over the package, or over `data` (a value's bytes) in the package's layout."""
        s = self.summary
        return Reader(self.data if data is None else data, s.order, at, s.compact)

    def name(self, index: int, number: int = 0) -> str:
        if not 0 <= index < len(self.names):
            raise UnrealError(f"name {index} of {len(self.names)}")
        return self.names[index] + (f"_{number - 1}" if number > 0 else "")

    def read_name(self, r: Reader) -> str:
        """A name where an object or a table has one: an index into the names, and from Unreal
        Engine 3 on a number."""
        return self.name(r.index()) if r.compact else self.name(*r.unpack("ii"))

    def has_stack(self, export: Export) -> bool:
        """RF_HasStack: the object's data starts with its script state."""
        return bool(export.flags & (RF_HAS_STACK_32 if self.summary.compact else RF_HAS_STACK))

    def object_name(self, index: int) -> str:
        """The name of the object an index names; "" for none."""
        if index == 0:
            return ""
        table = self.exports if index > 0 else self.imports
        at = index - 1 if index > 0 else -index - 1
        if at >= len(table):
            raise UnrealError(f"object index {index} is outside the tables")
        return table[at].name

    def outer_of(self, index: int) -> int:
        if index == 0:
            return 0
        return (self.exports[index - 1] if index > 0 else self.imports[-index - 1]).outer

    def path(self, index: int) -> str:
        """The object's name with its outers, as `Outer.Inner`; "" for none."""
        parts: list[str] = []
        while index and len(parts) < 64:  # a loop of outers in a damaged table ends here
            parts.append(self.object_name(index))
            index = self.outer_of(index)
        return ".".join(reversed(parts))

    def class_name(self, export: Export) -> str:
        """An export's class by name; a class itself (class index 0) is a "Class"."""
        return self.object_name(export.class_index) or "Class"

    def export_data(self, export: Export) -> bytes:
        if export.offset < 0 or export.offset + export.size > len(self.data):
            raise UnrealError(f"export {export.name}: its data passes the end of the package")
        return self.data[export.offset : export.offset + export.size]

    def find_export(self, spec: str) -> int:
        """An export's position in the table from its number, its name or its path. A name that
        more than one export has is refused, with the paths that tell them apart."""
        if spec.lstrip("#").isdigit():
            at = int(spec.lstrip("#"))
            if at >= len(self.exports):
                raise UnrealError(f"export {at}: the package has {len(self.exports)}")
            return at
        wanted = spec.lower()
        hits = [i for i, e in enumerate(self.exports) if e.name.lower() == wanted]
        if not hits:
            hits = [i for i in range(len(self.exports)) if self.path(i + 1).lower() == wanted]
        if len(hits) == 1:
            return hits[0]
        if not hits:
            raise UnrealError(f"no export named {spec}")
        some = ", ".join(f"#{i} {self.path(i + 1)}" for i in hits[:8])
        raise UnrealError(f"{len(hits)} exports are named {spec}: {some}")


def read(data: bytes, compression: str | None = None, jobs: int | None = None) -> Package:
    """A package's tables, from a plain or a compressed file."""
    stored = "none"
    if is_fully_compressed(data):
        data, kind = unpack_whole(data, compression, jobs)
        stored = f"fully {kind}"
    s = read_summary(data)
    if s.chunks:
        stored = stored if stored != "none" else s.compression_name
        data = decompress(data, compression, jobs)
    package = Package(data, s, [], [], [], [], stored)
    if s.compact:
        _tables_in_the_file(s, data)
    # the smallest row of each table, by layout: a compact index is one byte at least
    name_size, import_size, export_size = (5, 7, 12) if s.compact else (12, 28, 44)
    r = package.reader(s.name_offset)
    _fits(s.name_count, name_size, data, "names")
    for _ in range(s.name_count):
        package.names.append(r.string() if s.version >= NAME_LENGTH_FROM else r.cstring())
        package.name_flags.append(r.u32() if s.compact else r.u64())
    r.at = s.import_offset
    _fits(s.import_count, import_size, data, "imports")
    for _ in range(s.import_count):
        class_package, class_name = package.read_name(r), package.read_name(r)
        package.imports.append(Import(class_package, class_name, r.i32(), package.read_name(r)))
    r.at = s.export_offset
    _fits(s.export_count, export_size, data, "exports")
    read_export = _read_compact_export if s.compact else _read_export
    for _ in range(s.export_count):
        package.exports.append(read_export(package, r))
    return package


def _tables_in_the_file(s: Summary, data: bytes) -> None:
    """Unreal Engine 1 and 2 compress nothing. A game that does it in its own way leaves the
    summary plain and the tables' offsets past the end of what the file holds."""
    for what, count, offset in (("name", s.name_count, s.name_offset),
                                ("import", s.import_count, s.import_offset),
                                ("export", s.export_count, s.export_offset)):  # fmt: skip
        if count and not 0 <= offset < len(data):
            raise UnrealError(
                f"package version {s.version}, licensee {s.licensee}: the {what} table is at "
                f"{offset:#x}, past the end of the file ({len(data):#x} bytes). The game stores "
                "this package in its own way (compressed or encrypted), which is not read"
            )


def _read_compact_export(package: Package, r: Reader) -> Export:
    """An export of Unreal Engine 1 and 2. An object without data has no offset."""
    class_index, super_index = r.index(), r.index()
    outer = r.i32()
    name = package.read_name(r)
    flags = r.u32()
    size = r.index()
    offset = r.index() if size > 0 else 0
    return Export(class_index, super_index, outer, name, 0, flags, size, offset)


def _fits(count: int, item_size: int, data: bytes, what: str) -> None:
    if count < 0 or count * item_size > len(data):
        raise UnrealError(f"{count} {what}: more than the package can hold")


def _read_export(package: Package, r: Reader) -> Export:
    version = package.summary.version
    class_index, super_index, outer = r.unpack("3i")
    name = package.read_name(r)
    archetype = r.i32()
    flags = r.u64()
    size, offset = r.unpack("2i")
    if version < 543:
        r.bytes(12 * _count(r, 12))  # the component map: a name and an object index each
    export_flags = r.u32()
    r.bytes(4 * _count(r, 4))  # net object counts, one per generation
    r.bytes(16)  # the GUID of the package this export was cooked from
    if version >= 475:
        r.u32()  # that package's flags
    return Export(
        class_index, super_index, outer, name, archetype, flags, size, offset, export_flags
    )
