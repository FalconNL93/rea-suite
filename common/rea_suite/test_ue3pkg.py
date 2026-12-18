"""ue3pkg on synthetic packages built here (the layout ue3pkg.py describes): both byte orders, two
engine versions, chunks of each compressor, fully compressed files, and files it must refuse. No
game data. Opt-in: REA_UE3_SAMPLE=<a real package> prints what the reader finds in it."""

from __future__ import annotations

import os
import struct
import unittest
import zlib
from pathlib import Path

from rea_suite import ue3pkg
from rea_suite.test_lzx import uncompressed as lzx_uncompressed
from rea_suite.ue3pkg import TAG, Ue3Error

STORE_COMPRESSED = ue3pkg.PKG_STORE_COMPRESSED
FLAG = {"zlib": 1, "lzo": 2, "lzx": 4}


class Builder:
    """A package made piece by piece. Names are added on first use; `export` and `add_import`
    return the object index the tables use (positive for an export, negative for an import)."""

    def __init__(self, order: str = ">", version: int = 756, licensee: int = 0):
        self.order, self.version, self.licensee = order, version, licensee
        self.names: list[str] = ["None"]
        self.imports: list[bytes] = []
        # per export: its table row without the size and offset, and its data
        self.exports: list[tuple[bytes, bytes]] = []
        self.additional = ["Other"]

    def pack(self, fmt: str, *values) -> bytes:
        return struct.pack(self.order + fmt, *values)

    def string(self, text: str) -> bytes:
        if text.isascii():
            return self.pack("i", len(text) + 1) + text.encode() + b"\0"
        encoded = (text + "\0").encode("utf-16-le" if self.order == "<" else "utf-16-be")
        return self.pack("i", -(len(text) + 1)) + encoded

    def name(self, text: str, number: int = 0) -> bytes:
        if text not in self.names:
            self.names.append(text)
        return self.pack("ii", self.names.index(text), number)

    def add_import(self, class_package: str, class_name: str, outer: int, name: str) -> int:
        row = self.name(class_package) + self.name(class_name) + self.pack("i", outer)
        self.imports.append(row + self.name(name))
        return -len(self.imports)

    def export(self, class_index: int, outer: int, name: str, data: bytes, flags: int = 0,
               archetype: int = 0, number: int = 0) -> int:  # fmt: skip
        row = self.pack("3i", class_index, 0, outer) + self.name(name, number)
        self.exports.append((row + self.pack("iQ", archetype, flags), data))
        return len(self.exports)

    def export_row(self, head: bytes, size: int, offset: int) -> bytes:
        row = head + self.pack("ii", size, offset)
        if self.version < 543:
            row += self.pack("i", 1) + self.name("Sprite") + self.pack("i", 0)  # a component map
        row += self.pack("I", 0) + self.pack("ii", 1, 7) + bytes(16)  # one net object count, a GUID
        return row + (self.pack("I", 0) if self.version >= 475 else b"")

    def summary(self, offsets: tuple[int, int, int, int], header_size: int) -> bytes:
        names, imports, exports, depends = offsets
        s = self.pack("II", TAG, self.licensee << 16 | self.version) + self.pack("i", header_size)
        s += self.string("None") + self.pack("I", 0x00080009)
        s += self.pack("6i", len(self.names), names, len(self.exports), exports, len(self.imports), imports)  # fmt: skip
        s += self.pack("i", depends)
        if self.version >= 623:
            s += self.pack("3i", header_size, 0, 0)
        if self.version >= 584:
            s += self.pack("i", 0)
        s += bytes(range(16))
        s += self.pack("i3i", 1, len(self.exports), len(self.names), 3)
        s += self.pack("ii", 7026, 113) + self.pack("Ii", 0, 0)
        if self.version >= 482:
            s += self.pack("I", 0xCAFE)
        if self.version >= 516:
            s += self.pack("i", len(self.additional)) + b"".join(map(self.string, self.additional))
        return s

    def plain(self) -> bytes:
        names = b"".join(self.string(n) + self.pack("Q", 0x0007001000000000) for n in self.names)
        at_names = len(self.summary((0, 0, 0, 0), 0))
        at_imports = at_names + len(names)
        at_exports = at_imports + sum(map(len, self.imports))
        at_depends = at_exports + sum(len(self.export_row(h, 0, 0)) for h, _ in self.exports)
        at = header_size = at_depends + 4 * len(self.exports)
        rows = []
        for head, data in self.exports:
            rows.append(self.export_row(head, len(data), at))
            at += len(data)
        return b"".join([
            self.summary((at_names, at_imports, at_exports, at_depends), header_size), names,
            *self.imports, *rows, bytes(4 * len(self.exports)), *(d for _, d in self.exports),
        ])  # fmt: skip


def lzo_literals(data: bytes) -> bytes:
    """An LZO1X stream of one literal run and the end marker."""
    count = len(data)
    if 4 <= count <= 238:
        return bytes([17 + count]) + data + b"\x11\0\0"
    more, last = divmod(count - 18, 255)
    if count < 19 or last == 0:
        raise AssertionError("pick another length")
    return b"\0" + bytes(more) + bytes([last]) + data + b"\x11\0\0"


def pack_block(kind: str, data: bytes) -> bytes:
    if kind == "zlib":
        return zlib.compress(data)
    if kind == "lzo":
        return lzo_literals(data)
    stream = lzx_uncompressed(data)  # one LZX frame, led by its plain and compressed size
    if len(data) == ue3pkg.LZX_FRAME:
        return struct.pack(">H", len(stream)) + stream
    return b"\xff" + struct.pack(">HH", len(data), len(stream)) + stream


def chunk(order: str, kind: str, data: bytes, block_size: int) -> bytes:
    pieces = [data[i : i + block_size] for i in range(0, len(data), block_size)]
    blocks = [pack_block(kind, piece) for piece in pieces]
    head = struct.pack(order + "4I", TAG, block_size, sum(map(len, blocks)), len(data))
    sizes = [struct.pack(order + "2I", len(b), len(p)) for b, p in zip(blocks, pieces, strict=True)]
    return head + b"".join(sizes) + b"".join(blocks)


def compressed(plain: bytes, kind: str, chunk_size: int = 300, block_size: int = 110) -> bytes:
    """The package as a cooker stores it: the summary with the chunk table, then the chunks."""
    s = ue3pkg.read_summary(plain)
    body = [plain[i : i + chunk_size] for i in range(s.end, len(plain), chunk_size)]
    chunks = [chunk(s.order, kind, piece, block_size) for piece in body]
    table_size = 16 * len(chunks)
    table, offset, at = b"", s.end, s.end + table_size
    for piece, packed in zip(body, chunks, strict=True):
        table += struct.pack(s.order + "4i", offset, len(piece), at, len(packed))
        offset, at = offset + len(piece), at + len(packed)
    head = bytearray(plain[: s.compression_at])
    flags_at = 16 + struct.unpack_from(s.order + "i", plain, 12)[0]
    struct.pack_into(s.order + "I", head, flags_at, s.flags | STORE_COMPRESSED)
    counts = struct.pack(s.order + "Ii", FLAG[kind], len(chunks))
    return bytes(head) + counts + table + plain[s.chunks_end : s.end] + b"".join(chunks)


def sample(order: str = ">", version: int = 756) -> Builder:
    b = Builder(order, version)
    package_class = b.add_import("Core", "Class", -3, "Package")
    actor_class = b.add_import("Core", "Class", -4, "InterpActor")
    b.add_import("Core", "Package", 0, "Core")
    b.add_import("Core", "Package", 0, "Engine")
    world = b.export(package_class, 0, "TheWorld", bytes(12))
    b.export(actor_class, world, "InterpActor", bytes(range(200)), flags=1 << 57, number=1)
    b.export(actor_class, world, "InterpActor", b"second" * 90, number=2)
    b.export(0, 0, "Wäld", b"")
    return b


class Tables(unittest.TestCase):
    def test_both_byte_orders_and_versions(self) -> None:
        for order, version in ((">", 756), ("<", 756), (">", 490), ("<", 490)):
            with self.subTest(order=order, version=version):
                plain = sample(order, version).plain()
                p = ue3pkg.read(plain)
                s = p.summary
                self.assertEqual((s.order, s.version, s.licensee), (order, version, 0))
                self.assertEqual((s.folder, s.flags, s.engine_version, s.cooker_version), ("None", 0x00080009, 7026, 113))  # fmt: skip
                self.assertEqual(s.generations, [(4, len(p.names), 3)])
                self.assertEqual(s.guid, bytes(range(16)))
                self.assertEqual(s.package_source, 0xCAFE)
                self.assertEqual(s.additional_packages, ["Other"] if version >= 516 else [])
                self.assertEqual((s.header_size, s.end), (p.exports[0].offset, s.name_offset))
                self.assertEqual(p.compressed, "none")
                self.assertEqual(p.names[:3], ["None", "Core", "Class"])
                self.assertEqual(p.imports[1], ue3pkg.Import("Core", "Class", -4, "InterpActor"))
                self.assertEqual([p.path(-i) for i in (1, 2)], ["Core.Package", "Engine.InterpActor"])  # fmt: skip
                self.assertEqual([e.name for e in p.exports], ["TheWorld", "InterpActor_0", "InterpActor_1", "Wäld"])  # fmt: skip
                self.assertEqual([p.class_name(e) for e in p.exports], ["Package", "InterpActor", "InterpActor", "Class"])  # fmt: skip
                self.assertEqual(p.path(3), "TheWorld.InterpActor_1")
                self.assertEqual(p.exports[1].flags, 1 << 57)
                self.assertEqual(p.export_data(p.exports[1]), bytes(range(200)))
                self.assertEqual(p.export_data(p.exports[2]), b"second" * 90)

    def test_an_export_is_found_by_number_name_or_path(self) -> None:
        b = sample()
        b.export(-1, 2, "InterpActor", b"", number=1)  # the same name under another outer
        p = ue3pkg.read(b.plain())
        self.assertEqual(p.find_export("2"), 2)
        self.assertEqual(p.find_export("#0"), 0)
        self.assertEqual(p.find_export("interpactor_1"), 2)
        self.assertEqual(p.find_export("TheWorld.InterpActor_0"), 1)
        with self.assertRaisesRegex(Ue3Error, "2 exports are named InterpActor_0: #1 TheWorld"):
            p.find_export("InterpActor_0")
        with self.assertRaisesRegex(Ue3Error, "no export named Nobody"):
            p.find_export("Nobody")
        with self.assertRaisesRegex(Ue3Error, "the package has 5"):
            p.find_export("9")


class Compression(unittest.TestCase):
    def test_chunks_of_each_compressor_unpack_to_the_plain_package(self) -> None:
        for order in "<>":
            plain = sample(order).plain()
            for kind in ("zlib", "lzo", "lzx"):
                with self.subTest(order=order, kind=kind):
                    stored = compressed(plain, kind)
                    s = ue3pkg.read_summary(stored)
                    self.assertGreater(len(s.chunks), 2)
                    self.assertEqual(s.compression_name, kind)
                    self.assertEqual(ue3pkg.decompress(stored), plain)
                    p = ue3pkg.read(stored)
                    self.assertEqual((p.compressed, p.data), (kind, plain))
                    self.assertEqual(p.export_data(p.exports[2]), b"second" * 90)

    def test_a_plain_package_comes_back_as_it_is(self) -> None:
        plain = sample().plain()
        self.assertIs(ue3pkg.decompress(plain), plain)

    def test_a_full_lzx_frame_has_the_short_header(self) -> None:
        data = bytes(i * 7 & 255 for i in range(ue3pkg.LZX_FRAME))
        self.assertEqual(ue3pkg.unpack_block("lzx", pack_block("lzx", data), len(data)), data)

    def test_fully_compressed_packages(self) -> None:
        for order in "<>":
            plain = sample(order).plain()
            for kind in ("zlib", "lzo", "lzx"):
                with self.subTest(order=order, kind=kind):
                    whole = chunk(order, kind, plain, 0x20000)
                    self.assertTrue(ue3pkg.is_fully_compressed(whole))
                    p = ue3pkg.read(whole)
                    self.assertEqual((p.compressed, p.data), (f"fully {kind}", plain))
                    # the cooker's order: the chunks first, then the whole file
                    inner = compressed(plain, kind)
                    both = ue3pkg.read(chunk(order, kind, inner, 0x20000))
                    self.assertEqual((both.compressed, both.data), (f"fully {kind}", plain))

    def test_many_blocks_go_through_worker_processes(self) -> None:
        plain = sample().plain()
        stored = compressed(plain, "zlib", chunk_size=1 << 20, block_size=16)
        self.assertGreater(len(plain) // 16, ue3pkg.PARALLEL_FROM)
        self.assertEqual(ue3pkg.decompress(stored, jobs=2), plain)

    def test_damaged_chunks_are_refused(self) -> None:
        plain = sample().plain()
        stored = bytearray(compressed(plain, "zlib"))
        first = ue3pkg.read_summary(bytes(stored)).chunks[0].file_offset
        blocks_at = first + 16 + 8 * 3
        with self.assertRaisesRegex(Ue3Error, "zlib block does not unpack"):
            ue3pkg.decompress(
                bytes(stored[:blocks_at]) + b"\xff" * 8 + bytes(stored[blocks_at + 8 :])
            )
        with self.assertRaisesRegex(Ue3Error, "no compressed chunk"):
            ue3pkg.decompress(bytes(stored[:first]) + bytes(4) + bytes(stored[first + 4 :]))
        with self.assertRaisesRegex(Ue3Error, "do not add up"):
            ue3pkg.decompress(bytes(stored[: first + 19]) + b"\x7f" + bytes(stored[first + 20 :]))
        with self.assertRaisesRegex(Ue3Error, "lzx block does not unpack|LZX block"):
            ue3pkg.decompress(bytes(stored), compression="lzx")
        with self.assertRaisesRegex(Ue3Error, "not lzx, zlib, lzo"):
            ue3pkg.read(struct.pack(">4I2I", TAG, 0x20000, 8, 8, 8, 8) + b"\x99" * 8)


class Refusals(unittest.TestCase):
    def test_what_is_no_package_is_named(self) -> None:
        plain = sample().plain()
        with self.assertRaisesRegex(Ue3Error, "no Unreal package"):
            ue3pkg.read(b"PK\x03\x04" + bytes(64))
        with self.assertRaisesRegex(Ue3Error, "no Unreal package"):
            ue3pkg.read(b"")
        with self.assertRaisesRegex(Ue3Error, "version 68"):
            ue3pkg.read(struct.pack("<II", TAG, 68) + bytes(64))
        with self.assertRaisesRegex(Ue3Error, "the data ends"):
            ue3pkg.read(plain[:40])
        with self.assertRaisesRegex(Ue3Error, "the data ends|pass the end"):
            ue3pkg.read(plain[: ue3pkg.read_summary(plain).name_offset + 9])

    def test_counts_larger_than_the_file_are_refused(self) -> None:
        plain = bytearray(sample().plain())
        struct.pack_into(">i", plain, 25, 1 << 28)  # the name count, after the folder and the flags
        with self.assertRaisesRegex(Ue3Error, "names: more than the package can hold"):
            ue3pkg.read(bytes(plain))


@unittest.skipUnless(os.environ.get("REA_UE3_SAMPLE"), "reads a real UE3 package")
class RealPackage(unittest.TestCase):
    def test_a_real_package(self) -> None:
        package = ue3pkg.read(Path(os.environ["REA_UE3_SAMPLE"]).read_bytes())
        s = package.summary
        print(
            f"version {s.version}, licensee {s.licensee}, {package.compressed}, {len(package.data):,} bytes"
        )
        self.assertEqual(len(package.names), package.summary.name_count)
        self.assertEqual(len(package.exports), package.summary.export_count)
        for export in package.exports:
            package.export_data(export)


if __name__ == "__main__":
    unittest.main()
