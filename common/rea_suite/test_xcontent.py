"""Xbox 360 content packages (XContent headers, STFS and SVOD volumes), GPD files and their
`rea-suite xbox360` commands, on packages built here from the formats' layouts (no game bytes).

The builders place blocks by counting the hash tables in front of them, where the readers follow
Xenia's arithmetic, so the two agree only when both are right. Files are written sparse: a block
far into a volume costs only its own bytes.

Opt-in, read-only: REA_XBOX360_PACKAGE_SAMPLE=<a package or a Games on Demand folder> lists a real
package, reads its first file and checks an STFS volume's hashes. With `acceleration` (MIT or
Apache-2.0, not part of the suite) on PATH as well, that file is compared with its extraction.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from rea_suite import containers, gpd, stfs, svod, xbox360, xcontent
from rea_suite.test_containers import xdvdfs_sectors
from rea_suite.test_xex import TITLE, make_xex, png

BLOCK = 0x1000
SECTOR = 0x800
NAMES = {1: "Synthetic Arcade", 3: "Künstliche Spielhalle"}


def wide(text: str, room: int) -> bytes:
    return text.encode("utf-16-be").ljust(room, b"\0")


def make_header(magic: bytes, descriptor: bytes, **fields) -> bytearray:
    """A package header. Fields: content_type, volume (0 STFS, 1 SVOD), data_files, version
    (the metadata's: 1 or 2), names ({language number: text}), thumbnail, title_thumbnail."""
    out = bytearray(xcontent.HEADER_END)
    out[:4] = magic
    if magic == b"CON ":
        struct.pack_into(
            ">H5s20sB8s", out, 4, 0x1A8, b"\x01\x02\x03\x04\x05", b"X803395-001", 2, b"09-18-06"
        )
    version = fields.get("version", 1)
    struct.pack_into(">I", out, 0x340, 0xAD0E if magic == b"CON " else 0x971A)
    struct.pack_into(
        ">IIQIIII",
        out,
        0x344,
        fields.get("content_type", 0xD0000),
        version,
        0x5000,
        0x1234,
        0x100,
        0,
        TITLE,
    )
    out[0x364:0x368] = bytes([2, 0, 1, 1])
    out[0x379:0x39D] = descriptor
    struct.pack_into(">IQI", out, 0x39D, fields.get("data_files", 0), 0, fields.get("volume", 0))
    for language, text in fields.get("names", NAMES).items():
        at = 0x411 + 0x100 * (language - 1) if language <= 9 else 0x541A + 0x100 * (language - 10)
        out[at : at + 0x100] = wide(text, 0x100)
    out[0xD11 : 0xD11 + 0x100] = wide("Built in a test", 0x100)
    out[0x1611:0x1691] = wide("Nobody", 0x80)
    out[0x1691:0x1711] = wide("Synthetic", 0x80)
    for size_at, at, image in (
        (0x1712, 0x171A, fields.get("thumbnail", png())),
        (0x1716, 0x571A, fields.get("title_thumbnail", b"")),
    ):
        struct.pack_into(">I", out, size_at, len(image))
        out[at : at + len(image)] = image
    return out


# STFS


def stands_at(block: int, copies: int) -> int:
    """Where a data block stands, in blocks after the header: the blocks before it and every
    hash table in front. A level 0 table comes before each 170 blocks; a level 1 table before
    the second 170 and before each further 28900; the level 2 table before block 28900."""
    tables = block // 170 + 1
    if block >= 170:
        tables += block // 28900 + 1
    if block >= 28900:
        tables += 1
    return block + tables * copies


def table_stands_at(level: int, index: int, copies: int) -> int:
    """Where table `index` of a level stands: just before what it was written in front of."""
    if level == 0:
        return stands_at(index * 170, copies) - copies
    if level == 1:
        return stands_at(170 if index == 0 else index * 28900, copies) - 2 * copies
    return stands_at(28900, copies) - 3 * copies


def in_use_copy(level: int, index: int, copies: int) -> int:
    """Which of a table's two copies the test puts in use; both come up."""
    return (level + index) % 2 if copies == 2 else 0


def make_stfs(path: Path, files: dict, magic: bytes = b"LIVE", **options) -> Path:
    """A package with an STFS volume. A dict value is a directory. Options: the header's fields;
    spread (the files' blocks dealt out in turn, so no file lies in a row), chains ({path: the
    block numbers the file's data takes}), raw_names ({path: the name bytes to write instead})."""
    copies = 2 if magic == b"CON " else 1
    order, entries = [], []
    for name in sorted(files):
        parts = name.split("/")
        for depth in range(1, len(parts) + 1):
            if "/".join(parts[:depth]) not in order:
                order.append("/".join(parts[:depth]))
    table_blocks = max(1, -(-len(order) // 64))
    wanted = {n: -(-len(files[n]) // BLOCK) for n in order if isinstance(files.get(n), bytes)}
    chains: dict[str, list[int]] = {n: [] for n in wanted}
    free = table_blocks
    if options.get("spread"):
        while any(len(chain) < wanted[n] for n, chain in chains.items()):
            for n, chain in chains.items():
                if len(chain) < wanted[n]:
                    chain.append(free)
                    free += 1
    else:
        for n in chains:
            chains[n] = list(range(free, free + wanted[n]))
            free += wanted[n]
    chains.update(options.get("chains", {}))
    data: dict[int, bytes] = {}
    following: dict[int, int] = {}
    for n, chain in chains.items():
        for i, block in enumerate(chain):
            data[block] = files[n][i * BLOCK : (i + 1) * BLOCK].ljust(BLOCK, b"\0")
            following[block] = chain[i + 1] if i + 1 < len(chain) else 0xFFFFFF
    for n in order:
        parent = order.index(n.rsplit("/", 1)[0]) if "/" in n else 0xFFFF
        raw = options.get("raw_names", {}).get(n, n.rsplit("/", 1)[-1].encode("latin-1"))
        chain = chains.get(n, [])
        flags = len(raw) | (0 if n in chains else 0x80)
        count = len(chain).to_bytes(3, "little")
        first = (chain[0] if chain else 0).to_bytes(3, "little")
        size = len(files[n]) if n in chains else 0
        entries.append(
            raw.ljust(0x28, b"\0") + bytes([flags]) + count * 2 + first
            + struct.pack(">HIII", parent, size, 0, 0)
        )  # fmt: skip
    listing = b"".join(entries).ljust(table_blocks * BLOCK, b"\0")
    for i in range(table_blocks):
        data[i] = listing[i * BLOCK : (i + 1) * BLOCK]
        following[i] = i + 1 if i + 1 < table_blocks else 0xFFFFFF
    total = max(data) + 1
    levels = 1 + (total > 170) + (total > 28900)

    # The tables, from the data up; each entry: the SHA-1 of what is under it, and a word.
    tables: dict[tuple[int, int], bytearray] = {}

    def enter(level: int, number: int, under: bytes, word: int) -> None:
        table = tables.setdefault((level, number // 170), bytearray(BLOCK))
        entry = hashlib.sha1(under).digest() + struct.pack(">I", word)
        table[number % 170 * 24 : number % 170 * 24 + 24] = entry

    for block, content in data.items():
        enter(0, block, content, 0x80000000 | following[block])
    for level in range(1, levels):
        for (lower, index), content in list(tables.items()):
            if lower == level - 1:
                enter(level, index, content, in_use_copy(lower, index, copies) << 30)
    top = tables[levels - 1, 0]
    flags = (1 if copies == 1 else 0) | in_use_copy(levels - 1, 0, copies) << 1
    descriptor = (
        struct.pack("<BBBH", 0x24, 0, flags, table_blocks) + bytes(3)
        + hashlib.sha1(top).digest() + struct.pack(">II", total, 0)
    )  # fmt: skip
    header = make_header(magic, descriptor, **options)
    start = 0xB000 if magic == b"CON " else 0xA000
    with path.open("wb") as f:
        f.write(header)
        for block, content in data.items():
            f.seek(start + stands_at(block, copies) * BLOCK)
            f.write(content)
        for (level, index), content in tables.items():
            at = table_stands_at(level, index, copies)
            used = in_use_copy(level, index, copies)
            f.seek(start + (at + used) * BLOCK)
            f.write(content)
            if copies == 2:  # the copy not in use: an older state, here plain wrong
                f.seek(start + (at + 1 - used) * BLOCK)
                f.write(b"\xee" * BLOCK)
    return path


def digests(files: dict) -> dict[str, str | None]:
    """Each file's SHA-1, None for a directory: random megabytes compare and print quickly so."""
    return {
        n: hashlib.sha1(d).hexdigest() if isinstance(d, bytes) else None for n, d in files.items()
    }


def read_all(package: containers.Container) -> dict[str, str | None]:
    """Every entry of an open package as digests() gives the files it was built from."""
    entries = package.tree().entries
    return digests({e.path: {} if e.is_dir else b"".join(package.read(e)) for e in entries})


GAME = {
    "default.xex": make_xex(),
    "media/big.bin": os.urandom(3 * BLOCK + 123),
    "media/sub/small.txt": b"hello",
    "media/empty.dat": b"",
    "save": {},
}
EXPECTED = digests({**GAME, "media": {}, "media/sub": {}})


class Temp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def opened(self, path: Path) -> xcontent.Package:
        package = xcontent.open_package(path)
        self.addCleanup(package.close)
        return package

    def run_cli(self, *args: str) -> str:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(xbox360.main(["--caller-cwd", str(self.dir), *args]), 0)
        return out.getvalue()

    def refused(self, *args: str) -> str:
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit):
            xbox360.main(["--caller-cwd", str(self.dir), *args])
        return err.getvalue()


class HeaderTests(Temp):
    def test_a_live_package_names_its_signer_content_and_title(self):
        info = self.opened(make_stfs(self.dir / "a", GAME)).describe()
        self.assertEqual(info["signature"]["signed_by"], "Microsoft, for Xbox Live (LIVE)")
        self.assertIs(info["signature"]["verified"], False)
        self.assertEqual(
            (info["content_type"], info["content_type_name"]), ("000D0000", "Arcade Title")
        )
        self.assertEqual((info["title_id"], info["title_name"]), (f"{TITLE:08X}", "Synthetic"))
        self.assertEqual(
            info["display_name"], {"en-US": "Synthetic Arcade", "de-DE": "Künstliche Spielhalle"}
        )
        self.assertEqual(info["description"], {"en-US": "Built in a test"})
        self.assertEqual((info["publisher"], info["media_id"]), ("Nobody", "00001234"))

    def test_a_console_signed_package_names_the_console(self):
        signature = self.opened(make_stfs(self.dir / "a", GAME, b"CON ")).describe()["signature"]
        self.assertEqual(signature["signed_by"], "a console (CON)")
        self.assertEqual(
            (signature["console_id"], signature["console_part_number"], signature["console_type"]),
            ("0102030405", "X803395-001", "retail"),
        )

    def test_the_thumbnails_are_the_headers_pngs(self):
        path = make_stfs(self.dir / "a", GAME, title_thumbnail=png(32, 32))
        header = self.opened(path).header
        self.assertEqual((header.thumbnail, header.title_thumbnail), (png(), png(32, 32)))
        not_png = make_stfs(self.dir / "b", GAME, thumbnail=b"GIF89a" + bytes(20))
        self.assertEqual(self.opened(not_png).header.thumbnail, b"")

    def test_metadata_version_2_holds_three_more_languages(self):
        names = {1: "English", 11: "Polski", 12: "Русский"}
        header = self.opened(make_stfs(self.dir / "a", GAME, version=2, names=names)).header
        self.assertEqual(
            header.display_names(), {"en-US": "English", "pl-PL": "Polski", "ru-RU": "Русский"}
        )
        older = self.opened(make_stfs(self.dir / "b", GAME, version=1, names=names)).header
        self.assertEqual(older.display_names(), {"en-US": "English"})

    def test_a_name_with_control_characters_is_printed_escaped(self):
        header = self.opened(make_stfs(self.dir / "a", GAME, names={1: "a\x1b[2Jb"})).header
        self.assertEqual(header.display_names(), {"en-US": "a\\x1b[2Jb"})

    def test_what_is_no_package_is_refused(self):
        (self.dir / "x").write_bytes(b"XEX2" + bytes(0x10000))
        (self.dir / "short").write_bytes(b"LIVE" + bytes(100))
        with self.assertRaisesRegex(xcontent.XContentError, "no CON, LIVE or PIRS magic"):
            xcontent.open_package(self.dir / "x")
        with self.assertRaisesRegex(xcontent.XContentError, "less than a package's header"):
            xcontent.open_package(self.dir / "short")
        bad = bytearray(make_stfs(self.dir / "a", GAME).read_bytes())
        struct.pack_into(">I", bad, 0x3A9, 7)
        (self.dir / "bad").write_bytes(bad)
        with self.assertRaisesRegex(xcontent.XContentError, "volume descriptor type 7"):
            xcontent.open_package(self.dir / "bad")


class StfsTests(Temp):
    def test_a_read_only_volume_lists_and_reads_every_file(self):
        for spread in (False, True):
            with self.subTest(spread=spread):
                package = self.opened(make_stfs(self.dir / f"a{spread}", GAME, spread=spread))
                self.assertEqual(read_all(package), EXPECTED)
                info = package.describe()
                self.assertEqual((package.format, info["hash_levels"]), ("STFS", 1))
                self.assertIn("read-only", info["volume"])

    def test_a_read_write_volume_is_read_through_the_hash_table_copies_in_use(self):
        # 300 blocks: two level 0 tables under a level 1 table, each written twice; the copies
        # not in use hold other bytes, so a wrong choice breaks a chain.
        files = {"profile.gpd": os.urandom(250 * BLOCK), "b/second": os.urandom(48 * BLOCK + 5)}
        package = self.opened(make_stfs(self.dir / "save", files, b"CON ", spread=True))
        self.assertEqual(read_all(package), digests({**files, "b": {}}))
        info = package.describe()
        self.assertEqual((info["hash_levels"], info["volume_offset"]), (2, "0xb000"))
        self.assertIn("read/write", info["volume"])

    def test_three_hash_levels_are_followed(self):
        for magic in (b"PIRS", b"CON "):
            with self.subTest(magic=magic):
                far = os.urandom(7 * BLOCK - 7)
                # the last and first block under a level 0 and under a level 1 table, and on
                chains = {"far.bin": [3, 169, 170, 28899, 28900, 57800, 60000]}
                files = {"far.bin": far, "near.bin": b"n" * 5000}
                path = make_stfs(self.dir / magic.decode().strip(), files, magic, chains=chains)
                package = self.opened(path)
                self.assertEqual(package.describe()["hash_levels"], 3)
                self.assertEqual(read_all(package), digests(files))
                self.assertEqual(package.volume.verify()["bad"], [])

    def test_a_file_table_longer_than_one_block_is_followed(self):
        files = {f"d/f{i:03d}": bytes([i]) * 10 for i in range(100)}
        package = self.opened(make_stfs(self.dir / "many", files))
        self.assertEqual(read_all(package), digests({**files, "d": {}}))
        self.assertEqual(package.describe()["file_table_blocks"], 2)

    def test_verify_checks_blocks_and_tables_against_their_sha1(self):
        path = make_stfs(self.dir / "a", GAME)
        good = self.opened(path).volume.verify()
        self.assertEqual((good["bad"], good["tables_checked"]), ([], 1))
        self.assertEqual(good["blocks_checked"], 1 + 5 + 4 + 1)  # table, xex, big.bin, small.txt
        data = bytearray(path.read_bytes())
        at = data.index(GAME["media/big.bin"][:64])
        data[at + BLOCK + 5] ^= 1  # in the file's second block
        (self.dir / "changed").write_bytes(data)
        self.assertEqual(
            self.opened(self.dir / "changed").volume.verify()["bad"], ["media/big.bin: block 7"]
        )
        data[0xA000 + 30] ^= 1  # in the level 0 table: a hash, so the block and the table fail
        (self.dir / "table").write_bytes(data)
        bad = self.opened(self.dir / "table").volume.verify()["bad"]
        self.assertIn("the hash table at block 0 after the header", bad)

    def test_a_chain_that_ends_early_is_an_error_not_short_output(self):
        chains = {"media/big.bin": [20, 21]}  # the size asks for four blocks
        package = self.opened(make_stfs(self.dir / "a", GAME, chains=chains))
        entry = containers.find(package.tree(), "media/big.bin")
        with self.assertRaisesRegex(ValueError, "chain ends after 2 of 4 blocks"):
            b"".join(package.read(entry))

    def test_unsafe_names_and_files_larger_than_the_package_are_skipped(self):
        files = {"ok": b"1", "up": b"2", "sub/in": b"3", "huge": b"4"}
        raw = {"up": b"..", "sub": b"a:b"}
        data = bytearray(make_stfs(self.dir / "a", files, raw_names=raw).read_bytes())
        at = data.index(b"huge".ljust(0x28, b"\0"))
        struct.pack_into(">I", data, at + 0x34, 1 << 30)
        (self.dir / "bad").write_bytes(data)
        tree = self.opened(self.dir / "bad").tree()
        self.assertEqual([e.path for e in tree.entries], ["ok"])
        self.assertEqual(len(tree.skipped), 4)  # "..", "a:b", the file under it, "huge"

    def test_directories_that_name_each_other_as_parent_end(self):
        data = bytearray(make_stfs(self.dir / "a", {"a/b/f": b"1"}).read_bytes())
        at = data.index(b"a".ljust(0x28, b"\0"))
        struct.pack_into(">H", data, at + 0x32, 1)  # a's parent: b, whose parent is a
        (self.dir / "loop").write_bytes(data)
        tree = self.opened(self.dir / "loop").tree()
        self.assertEqual((tree.entries, len(tree.skipped)), ([], 3))

    def test_a_package_cut_short_is_refused_not_overread(self):
        data = make_stfs(self.dir / "a", GAME).read_bytes()
        (self.dir / "cut").write_bytes(data[: 0xA000 + 9 * BLOCK])  # big.bin's last block is gone
        package = self.opened(self.dir / "cut")
        entry = containers.find(package.tree(), "media/big.bin")
        with self.assertRaisesRegex(ValueError, "past the package's end"):
            b"".join(package.read(entry))
        (self.dir / "no-volume").write_bytes(data[:0xA000])
        with self.assertRaisesRegex(ValueError, "past the package's end"):
            self.opened(self.dir / "no-volume").tree()


# SVOD


def make_god(folder: Path, files: dict, layout: str = "enhanced GDF", **options) -> Path:
    """A Games on Demand game: the header file `folder/GAME` and `folder/GAME.data/Data####`.
    Each data file: a level 1 hash table, then a level 0 hash table before each 0x198 sectors,
    0x14388 sectors a file. The XDVDFS partition's sector 32 is the volume's first in the
    layouts that keep the descriptor at 0x2000; XSF keeps the whole image. Options: pin (a file
    at a sector of its own), missing (a data file left out)."""
    start, shift, base = {
        "enhanced GDF": (17, 2, 0),
        "data files": (16, 0, 0),
        "XSF (a converted disc image)": (0, 0, 0),
        "single file": (16, 0, 0xB000),
    }[layout]
    sectors, _ = xdvdfs_sectors(files, options.get("pin"))
    features = 0x40 if layout == "enhanced GDF" else 0
    descriptor = bytes([0x24, 0, 0, 0]) + bytes(20) + bytes([features]) + bytes(3)
    descriptor += start.to_bytes(3, "little") + bytes(5)
    last = max(s + len(c) // SECTOR for s, c in sectors.items())
    count = (last - 2 * start + shift) // 0x14388 + 1
    folder.mkdir(parents=True, exist_ok=True)
    header = make_header(b"LIVE", descriptor, content_type=0x7000, volume=1, data_files=count)
    (folder / "GAME").write_bytes(header)
    data = folder / "GAME.data"
    data.mkdir()
    out = {i: (data / f"Data{i:04d}").open("wb") for i in range(count)}
    pieces = [
        (first + i // SECTOR, content[i : i + SECTOR].ljust(SECTOR, b"\0"))
        for first, content in sectors.items()
        for i in range(0, len(content), SECTOR)
    ]
    for sector, piece in pieces:
        index, inside = divmod(sector - 2 * start + shift, 0x14388)
        out[index].seek(base + 0x1000 + (inside // 0x198 + 1) * 0x1000 + inside * SECTOR)
        out[index].write(piece)
    for f in out.values():
        f.close()
    if "missing" in options:
        (data / f"Data{options['missing']:04d}").unlink()
    return folder


class SvodTests(Temp):
    def test_every_layout_is_found_and_read(self):
        for layout, *_ in svod.LAYOUTS:
            with self.subTest(layout):
                package = self.opened(make_god(self.dir / layout, GAME, layout))
                self.assertEqual(read_all(package), EXPECTED)
                info = package.describe()
                self.assertEqual((package.format, info["layout"]), ("SVOD", layout))
                self.assertEqual(info["content_type_name"], "Game on Demand")

    def test_a_game_is_opened_by_its_folder_its_data_folder_or_its_header_file(self):
        folder = make_god(self.dir / "god", GAME)
        for path in (folder, folder / "GAME.data", folder / "GAME"):
            with self.subTest(path.name):
                self.assertEqual(read_all(self.opened(path)), EXPECTED)

    def test_a_file_is_read_across_hash_tables_and_data_files(self):
        # 0x198 sectors lie between two hash tables and 0x14388 in a data file: both are crossed.
        files = {"long.bin": os.urandom(0x1A0 * SECTOR + 9), "far.bin": os.urandom(5 * SECTOR)}
        pin = {"far.bin": 0x14388 + 32 - 2}  # two sectors in Data0000, three in Data0001
        package = self.opened(make_god(self.dir / "god", files, "data files", pin=pin))
        self.assertEqual(read_all(package), digests(files))
        self.assertEqual(package.describe()["data_files"], 2)

    def test_a_missing_data_file_or_folder_is_refused(self):
        pin = {"far.bin": 0x14388 + 100}
        folder = make_god(self.dir / "god", {"far.bin": b"x"}, pin=pin, missing=1)
        with self.assertRaisesRegex(ValueError, "names 2 data files, the folder holds 1"):
            xcontent.open_package(folder)
        shutil.rmtree(folder / "GAME.data")
        with self.assertRaisesRegex(ValueError, "no data folder GAME.data"):
            xcontent.open_package(folder / "GAME")
        with self.assertRaisesRegex(ValueError, "0 Games on Demand packages in this folder"):
            xcontent.open_package(folder)

    def test_a_file_past_the_data_files_is_skipped(self):
        folder = make_god(self.dir / "god", {"a": b"1", "b": b"2"})
        data = bytearray((folder / "GAME.data/Data0000").read_bytes())
        at = data.index(b"\x20\x01b") - 8  # b's entry: sector, size, attributes, name
        struct.pack_into("<I", data, at, 0x7000000)
        (folder / "GAME.data/Data0000").write_bytes(data)
        tree = self.opened(folder).tree()
        self.assertEqual(([e.path for e in tree.entries], len(tree.skipped)), (["a"], 1))


# GPD


def xdbf_file(entries: list[tuple[int, int, bytes]]) -> bytes:
    table, data = b"", b""
    for namespace, entry_id, content in entries:
        table += struct.pack(">HQII", namespace, entry_id, len(data), len(content))
        data += content
    return (
        struct.pack(">4sIIIII", b"XDBF", 0x10000, len(entries), len(entries), 0, 0) + table + data
    )


def text16(*texts: str) -> bytes:
    return b"".join(t.encode("utf-16-be") + b"\0\0" for t in texts)


FILETIME_2010 = 129067776000000000  # 2010-01-01T00:00:00Z
GPD = xdbf_file(
    [
        (
            gpd.ACHIEVEMENT,
            1,
            struct.pack(">IIIiIq", 0x1C, 1, 7, 25, 0x30003, FILETIME_2010)
            + text16("First", "Did it", "Do it"),
        ),
        (
            gpd.ACHIEVEMENT,
            2,
            struct.pack(">IIIiIq", 0x1C, 2, 8, 50, 0x8 | 4, 0) + text16("Second", "Done", "Hidden"),
        ),
        (gpd.ACHIEVEMENT, 0x100000000, bytes(16)),
        (gpd.IMAGE, 7, png()),
        (gpd.SETTING, 0x10040006, struct.pack(">IHHB7xi", 0x10040006, 0, 0, 1, 1250)),
        (
            gpd.SETTING,
            0x402C0011,
            struct.pack(">IHHB7xI4x", 0x402C0011, 0, 0, 4, 6) + text16("Hi"),
        ),
        (gpd.SETTING, 0x63E83FFF, struct.pack(">IHHB7xI4x", 0x63E83FFF, 0, 0, 6, 3) + b"abc"),
        (
            gpd.TITLE,
            TITLE,
            struct.pack(">Iiiii2x6BIq", TITLE, 12, 3, 200, 45, 0, 0, 0, 0, 0, 0, 0, FILETIME_2010)
            + text16("Synthetic"),
        ),
        (gpd.STRING, 0x8000, text16("Synthetic")),
        (9, 5, b"??"),
    ]
)


class GpdTests(Temp):
    def test_achievements_carry_their_state(self):
        first, second = gpd.read(GPD)["achievements"]
        self.assertEqual(
            (first["name"], first["description"], first["lockedDescription"]),
            ("First", "Did it", "Do it"),
        )
        self.assertEqual((first["earned"], first["earnedOnline"], first["secret"]), (True,) * 3)
        self.assertEqual(
            (first["unlocked"], first["gamerscore"], first["type"], first["image"]),
            ("2010-01-01T00:00:00Z", 25, "Unlock", 7),
        )
        self.assertEqual(
            (second["earned"], second["secret"], second["unlocked"], second["type"]),
            (False, False, None, "Event"),
        )

    def test_settings_titles_strings_and_images_are_read(self):
        found = gpd.read(GPD)
        score, motto, binary = found["settings"]
        self.assertEqual(
            (score["name"], score["type"], score["value"]), ("gamerscore", "int32", 1250)
        )
        self.assertEqual((motto["name"], motto["value"]), ("motto", "Hi"))
        self.assertEqual((binary["bytes"], binary["value"]), (3, b"abc".hex()))
        [title] = found["titles"]
        self.assertEqual(
            (title["titleId"], title["name"], title["achievementsEarned"], title["gamerscore"]),
            (f"{TITLE:08X}", "Synthetic", 3, 200),
        )
        self.assertEqual(title["lastPlayed"], "2010-01-01T00:00:00Z")
        self.assertEqual(found["strings"], {"0x8000": "Synthetic"})
        self.assertEqual(found["images"], {7: png()})
        self.assertEqual(found["syncEntries"], 1)
        self.assertEqual(found["unknown"], [{"namespace": 9, "id": "0x5", "bytes": 2}])

    def test_a_damaged_entry_is_listed_and_the_rest_read(self):
        cut = xdbf_file([(gpd.ACHIEVEMENT, 1, bytes(10)), (gpd.STRING, 1, text16("kept"))])
        found = gpd.read(cut)
        self.assertEqual((found["achievements"], found["strings"]), ([], {"0x1": "kept"}))
        self.assertEqual(len(found["unknown"]), 1)
        with self.assertRaisesRegex(ValueError, "GPD: not an XDBF"):
            gpd.read(b"nope" + bytes(40))

    def test_the_cli_reads_a_gpd_taken_out_of_a_profile_package(self):
        make_stfs(self.dir / "profile", {"FFFE07D1.gpd": GPD}, b"CON ", content_type=0x10000)
        self.run_cli("package", "extract", "profile", "-o", "out")
        found = json.loads(self.run_cli("gpd", "out/FFFE07D1.gpd", "--images", "pictures"))
        self.assertEqual(found["images"], [7])
        self.assertEqual(len(found["achievements"]), 2)
        self.assertEqual((self.dir / "pictures/7.png").read_bytes(), png())


class CommandTests(Temp):
    def test_package_info_list_and_extract(self):
        make_stfs(self.dir / "arcade", GAME)
        info = json.loads(self.run_cli("package", "info", "arcade", "--verify"))
        self.assertEqual((info["format"], info["files"], info["directories"]), ("STFS", 4, 3))
        self.assertEqual(info["default_xex"]["title_id"], f"{TITLE:08X}")
        self.assertEqual(info["hashes"]["bad"], [])
        self.assertIn("5\tmedia/sub/small.txt\n", self.run_cli("package", "list", "arcade"))
        self.run_cli("package", "extract", "arcade", "media", "-o", "out")
        self.assertEqual((self.dir / "out/media/big.bin").read_bytes(), GAME["media/big.bin"])
        self.assertFalse((self.dir / "out/default.xex").exists())

    def test_package_info_writes_the_thumbnails(self):
        make_stfs(self.dir / "arcade", GAME)
        self.run_cli("package", "info", "arcade", "--thumbnail", "t.png", "-o", "info.json")
        self.assertEqual((self.dir / "t.png").read_bytes(), png())
        self.assertIn(
            "no title thumbnail",
            self.refused("package", "info", "arcade", "--title-thumbnail", "x.png"),
        )

    def test_disc_and_package_take_a_games_on_demand_folder(self):
        make_god(self.dir / "god", GAME)
        for command in ("disc", "package"):
            with self.subTest(command):
                info = json.loads(self.run_cli(command, "info", "god"))
                self.assertEqual((info["format"], info["layout"]), ("SVOD", "enhanced GDF"))
                self.assertEqual(info["default_xex"]["title_id"], f"{TITLE:08X}")
        self.run_cli("disc", "extract", "god/GAME", "default.xex", "-o", "out")
        self.assertEqual((self.dir / "out/default.xex").read_bytes(), GAME["default.xex"])
        self.assertIn("checks an STFS volume", self.refused("package", "info", "god", "--verify"))

    def test_spa_reads_the_default_xex_of_a_package(self):
        make_stfs(self.dir / "arcade", GAME)
        self.run_cli("spa", "arcade", "--out", "spa")
        self.assertEqual((self.dir / "spa/images/32768.png").read_bytes(), png())

    def test_patch_takes_the_xexp_named_after_the_base_out_of_a_title_update(self):
        (self.dir / "codmp.xex").write_bytes(make_xex())
        update = {"default.xexp": b"not this", "codmp.xexp": b"XEX2" + bytes(60)}
        make_stfs(self.dir / "tu", update, content_type=0xB0000)
        # The right member reaches the patcher, which refuses these bytes as no patch.
        error = self.refused("patch", "codmp.xex", "tu", "-o", "out.bin")
        self.assertIn("module flags say it is not a patch", error)
        (self.dir / "other.xex").write_bytes(make_xex())
        self.assertIn(
            "2 .xexp files in the package", self.refused("patch", "other.xex", "tu", "-o", "o")
        )
        make_stfs(self.dir / "none", {"readme": b"x"})
        self.assertIn(
            "0 .xexp files in the package (none)",
            self.refused("patch", "codmp.xex", "none", "-o", "o"),
        )


@unittest.skipUnless(
    os.environ.get("REA_XBOX360_PACKAGE_SAMPLE"),
    "set REA_XBOX360_PACKAGE_SAMPLE=<package or Games on Demand folder>",
)
class SampleTests(Temp):
    def first_file(self) -> tuple[xcontent.Package, containers.Entry]:
        package = self.opened(Path(os.environ["REA_XBOX360_PACKAGE_SAMPLE"]))
        tree = package.tree()
        self.assertEqual(tree.skipped, [])
        return package, next(e for e in tree.entries if not e.is_dir)

    def test_a_real_package_lists_reads_and_holds_its_hashes(self):
        package, entry = self.first_file()
        self.assertEqual(sum(len(c) for c in package.read(entry)), entry.size)
        self.assertTrue(package.describe()["title_id"])
        if isinstance(package.volume, stfs.StfsVolume):
            self.assertEqual(package.volume.verify()["bad"], [])

    @unittest.skipUnless(shutil.which("acceleration"), "acceleration is not on PATH")
    def test_the_first_file_matches_accelerations_extraction(self):
        package, entry = self.first_file()
        sample = os.environ["REA_XBOX360_PACKAGE_SAMPLE"]
        run = subprocess.run(
            ["acceleration", sample, "extract", entry.path, str(self.dir)],
            capture_output=True,
            check=False,
            text=True,
            timeout=600,
        )
        if run.returncode:
            self.skipTest(f"acceleration did not extract it: {run.stderr.strip()[:200]}")
        [theirs] = [p for p in self.dir.rglob(entry.path.rsplit("/", 1)[-1]) if p.is_file()]
        self.assertEqual(theirs.read_bytes(), b"".join(package.read(entry)))


if __name__ == "__main__":
    unittest.main()
