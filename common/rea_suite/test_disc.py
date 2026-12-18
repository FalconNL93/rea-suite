"""`rea-suite disc` and its readers, on files made here by small writers that follow each format's
description (no game bytes): ECM, CSO and ZSO, a CloneCD control file, a PS1 EBOOT, a CHD header.

chdman is a separate program: where it is installed a small CHD is made and converted back,
elsewhere (CI's image) that one test is skipped and the command line is checked instead.

Opt-in, read-only: REA_CHD_SAMPLE=<a .chd> compares the header read here with `chdman info`.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import struct
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

from rea_suite import ccd, cdsector, chd, ciso, disc, ecm, lz4block, pbp

# CD sectors


def sector(kind: int, seed: int, address: bytes = b"\x00\x02\x00") -> bytes:
    """A whole raw sector of the kind, its data made from the seed."""
    data = bytes((seed + i) & 0xFF for i in range(2324))
    if kind == cdsector.MODE1:
        return cdsector.build(kind, address, data[:2048])
    subheader = bytes([0, 0, 0x20 if kind == cdsector.MODE2_FORM2 else 0x08, 0])
    size = 2048 if kind == cdsector.MODE2_FORM1 else 2324
    whole = bytearray(cdsector.build(kind, b"", subheader + data[:size]))
    whole[12:15] = address
    return bytes(whole)


def plain_ecc(sector_bytes: bytes, zero_address: bool) -> bytes:
    """P and Q a byte at a time, as the standard words them: the check on the fast path."""
    double = [(i << 1) ^ (0x11D if i & 0x80 else 0) for i in range(256)]
    back = {i ^ double[i]: i for i in range(256)}
    work = bytearray(sector_bytes)
    if zero_address:
        work[12:16] = bytes(4)
    for major_count, minor_count, major_step, minor_step, at in (
        (86, 24, 2, 86, 0x81C),
        (52, 43, 86, 88, 0x8C8),
    ):
        size = major_count * minor_count
        for major in range(major_count):
            index = (major >> 1) * major_step + (major & 1)
            a = b = 0
            for _ in range(minor_count):
                value = work[12 + index]
                index = (index + minor_step) % size
                a = double[a ^ value]
                b ^= value
            a = back[double[a] ^ b]
            work[at + major] = a
            work[at + major + major_count] = a ^ b
    return bytes(work[0x81C:0x930])


class SectorTests(unittest.TestCase):
    def test_the_edc_is_the_crc_of_polynomial_d8018001_bit_by_bit(self):
        data = bytes(range(256)) * 3
        value = 0
        for byte in data:
            value ^= byte
            for _ in range(8):
                value = (value >> 1) ^ (0xD8018001 if value & 1 else 0)
        self.assertEqual(cdsector.edc(data), value)
        self.assertEqual(cdsector.edc(data[100:], cdsector.edc(data[:100])), value)

    def test_the_ecc_of_all_columns_at_once_is_the_ecc_byte_by_byte(self):
        for kind, zero in ((cdsector.MODE1, False), (cdsector.MODE2_FORM1, True)):
            with self.subTest(kind):
                made = sector(kind, 7, b"\x12\x34\x56")
                self.assertEqual(made[0x81C:], plain_ecc(made, zero))

    def test_each_kind_has_its_layout(self):
        mode1 = sector(cdsector.MODE1, 1)
        self.assertEqual((mode1[:12], mode1[15]), (cdsector.SYNC, 1))
        self.assertEqual(mode1[0x814:0x81C], bytes(8))
        form1 = sector(cdsector.MODE2_FORM1, 1)
        self.assertEqual((form1[15], form1[16:20]), (2, form1[20:24]))
        form2 = sector(cdsector.MODE2_FORM2, 1)
        self.assertEqual(int.from_bytes(form2[0x92C:], "little"), cdsector.edc(form2[16:0x92C]))


# ECM


def ecm_count(kind: int, count: int) -> bytes:
    """A record's header: the type and the count minus one, 5 bits then 7 at a time."""
    count -= 1
    out = bytearray([kind | (count & 0x1F) << 2])
    count >>= 5
    while count:
        out[-1] |= 0x80
        out.append(count & 0x7F)
        count >>= 7
    return bytes(out)


def make_ecm(parts: list[tuple[int, list[bytes]]]) -> tuple[bytes, bytes]:
    """An ECM file of the parts and the image it stands for. A part is a type and its items:
    for type 0 one bytes value, for a sector type whole 2352-byte sectors."""
    packed, image = bytearray(ecm.MAGIC), bytearray()
    for kind, items in parts:
        if kind == 0:
            packed += ecm_count(0, len(items[0])) + items[0]
            image += items[0]
            continue
        packed += ecm_count(kind, len(items))
        for whole in items:
            if kind == cdsector.MODE1:
                packed += whole[12:15] + whole[16:0x810]
                image += whole
            else:
                packed += whole[20 : 0x818 if kind == cdsector.MODE2_FORM1 else 0x92C]
                image += whole[16:]
    packed += b"\xfc\xff\xff\xff\x3f" + cdsector.edc(bytes(image)).to_bytes(4, "little")
    return bytes(packed), bytes(image)


def ecm_of_a_disc() -> tuple[bytes, bytes]:
    """As the encoder cuts a disc: Mode 1 sectors whole, a Mode 2 sector's first 16 bytes as
    plain bytes and the rest as a record, and bytes that are no sector (audio) as they are."""
    form1 = [sector(cdsector.MODE2_FORM1, n, bytes([0, 2, n])) for n in range(3)]
    form2 = sector(cdsector.MODE2_FORM2, 9, b"\x00\x02\x09")
    parts: list[tuple[int, list[bytes]]] = [
        (cdsector.MODE1, [sector(cdsector.MODE1, n, bytes([0, 2, n])) for n in range(40)]),
        (0, [bytes(range(200)) * 3]),
    ]
    for whole in form1:
        parts += [(0, [whole[:16]]), (cdsector.MODE2_FORM1, [whole])]
    parts += [(0, [form2[:16]]), (cdsector.MODE2_FORM2, [form2])]
    return make_ecm(parts)


class EcmTests(unittest.TestCase):
    def test_a_disc_of_every_sector_type_comes_back_byte_for_byte(self):
        packed, image = ecm_of_a_disc()
        out = io.BytesIO()
        self.assertEqual(ecm.unpack(io.BytesIO(packed), out), len(image))
        self.assertEqual(out.getvalue(), image)
        self.assertLess(len(packed), len(image))

    def test_a_count_of_more_than_five_bits_reads(self):
        self.assertEqual(ecm._record(io.BytesIO(ecm_count(1, 40))), (1, 39))
        self.assertEqual(ecm._record(io.BytesIO(ecm_count(0, 70_000))), (0, 69_999))
        self.assertEqual(ecm._record(io.BytesIO(b"\xfc\xff\xff\xff\x3f")), (0, ecm.END))

    def test_a_wrong_check_value_is_refused(self):
        packed, _ = ecm_of_a_disc()
        damaged = packed[:-4] + bytes(4)
        with self.assertRaisesRegex(ecm.EcmError, "check value"):
            ecm.unpack(io.BytesIO(damaged), io.BytesIO())

    def test_a_file_that_ends_early_and_one_of_another_kind_are_refused(self):
        packed, _ = ecm_of_a_disc()
        with self.assertRaisesRegex(ecm.EcmError, "ends in the middle"):
            ecm.unpack(io.BytesIO(packed[:5000]), io.BytesIO())
        with self.assertRaisesRegex(ecm.EcmError, "no ECM magic"):
            ecm.unpack(io.BytesIO(b"RIFF" + bytes(20)), io.BytesIO())

    def test_the_records_give_the_image_size_without_decoding(self):
        packed, image = ecm_of_a_disc()
        found = ecm.records(io.BytesIO(packed))
        self.assertEqual(ecm.decoded_size(found), len(image))
        self.assertEqual(found[0], (cdsector.MODE1, 40))


# CSO and ZSO


def lz4_length(value: int) -> bytes:
    """The bytes after a token whose nibble is 15: each adds, 255 means one more follows."""
    out = bytearray()
    while value >= 255:
        out.append(255)
        value -= 255
    return bytes(out + bytes([value]))


def lz4_run(byte: int, size: int) -> bytes:
    """An LZ4 block of one byte repeated: a literal, a match on it, then 5 literals to end."""
    match = size - 1 - 5
    return (
        bytes([0x1F, byte, 1, 0]) + lz4_length(match - 4 - 15) + bytes([0x50]) + bytes([byte]) * 5
    )


def make_ciso(
    iso: bytes, magic: bytes = b"CISO", version: int = 1, shift: int = 0, block: int = 2048
) -> bytes:
    """A CSO or ZSO: a block that is one byte repeated is compressed (deflate, or LZ4 in a ZSO and
    in every second such block of a version 2 file), any other block is stored. Version 2 has no
    flag for a stored block, only its length, so a short last block is compressed there."""
    count = -(-len(iso) // block)
    data_at = 24 + 4 * (count + 1)
    data_at += -data_at % (1 << shift)
    body, index = bytearray(), []
    for number in range(count):
        plain = iso[number * block : (number + 1) * block]
        flag, packed = 0, plain
        if len(set(plain)) == 1 and len(plain) == block:
            lz4 = magic == b"ZISO" or (version == 2 and number % 2)
            if lz4:
                packed = lz4_run(plain[0], block)
            else:
                squeeze = zlib.compressobj(9, zlib.DEFLATED, -15)
                packed = squeeze.compress(plain) + squeeze.flush()
            flag = ciso.STORED if lz4 and version == 2 else 0
        elif version != 2:
            flag = ciso.STORED
        elif len(plain) < block:
            squeeze = zlib.compressobj(9, zlib.DEFLATED, -15)
            packed = squeeze.compress(plain) + squeeze.flush()
        index.append(flag | (data_at + len(body)) >> shift)
        body += packed + b"\xaa" * (-len(packed) % (1 << shift))
    index.append((data_at + len(body)) >> shift)
    header = ciso.HEADER.pack(magic, 24, len(iso), block, version, shift)
    table = struct.pack(f"<{len(index)}I", *index)
    return (header + table).ljust(data_at, b"\0") + body


ISO = bytes(2048) * 3 + bytes(range(256)) * 8 + b"\x07" * 4096 + os.urandom(2048) + b"tail" * 100


class CisoTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def unpacked(self, data: bytes) -> bytes:
        path = self.dir / "image"
        path.write_bytes(data)
        image = ciso.Ciso.open(path)
        try:
            return b"".join(image.all_blocks())
        finally:
            image.close()

    def test_the_lz4_run_made_here_is_a_block_the_readers_take(self):
        self.assertEqual(lz4block.unpack(lz4_run(7, 2048), 2048), b"\x07" * 2048)
        self.assertEqual(lz4block.unpack(lz4_run(7, 2048) + b"\xaa" * 9, 2048, padded=True), b"\x07" * 2048)  # fmt: skip
        with self.assertRaises(ValueError):
            lz4block.unpack(lz4_run(7, 2048) + b"\xaa" * 9, 2048)

    def test_every_variant_gives_the_iso_back(self):
        variants = (
            ("CSO 1", b"CISO", 1, 0),
            ("CSO 0, shifted", b"CISO", 0, 2),
            ("ZSO", b"ZISO", 1, 0),
            ("ZSO, shifted", b"ZISO", 1, 4),
            ("CSO 2", b"CISO", 2, 0),
            ("CSO 2, shifted", b"CISO", 2, 3),
        )
        for name, magic, version, shift in variants:
            with self.subTest(name):
                self.assertEqual(self.unpacked(make_ciso(ISO, magic, version, shift)), ISO)

    def test_the_last_block_may_be_short(self):
        iso = ISO[: 2048 * 4 + 100]
        self.assertEqual(self.unpacked(make_ciso(iso)), iso)

    def test_a_crafted_header_is_refused_before_anything_is_read(self):
        good = make_ciso(ISO)
        huge = good[:8] + struct.pack("<Q", 1 << 60) + good[16:]
        zero_block = good[:16] + struct.pack("<I", 0) + good[20:]
        version = good[:20] + b"\x09" + good[21:]
        for name, data, said in (
            ("size", huge, "index is longer"),
            ("block", zero_block, "out of range"),
            ("version", version, "version 9"),
            ("magic", b"NOPE" + good[4:], "no CISO or ZISO"),
        ):
            with self.subTest(name), self.assertRaisesRegex(ciso.CisoError, said):
                self.unpacked(data)

    def test_a_block_outside_the_file_and_a_damaged_one_are_refused(self):
        good = bytearray(make_ciso(ISO))
        cut = bytes(good[:-3000])
        with self.assertRaisesRegex(ciso.CisoError, "outside the file"):
            self.unpacked(cut)
        first = struct.unpack_from("<I", good, 24)[0]
        good[first : first + 4] = b"\xff\xff\xff\xff"
        with self.assertRaisesRegex(ciso.CisoError, "block 0"):
            self.unpacked(bytes(good))


# CloneCD

CCD_WITH_TRACKS = """[CloneCD]
Version=3
[Disc]
TocEntries=5
Sessions=1
[Session 1]
PreGapMode=2
[Entry 0]
Session=1
Point=0xa0
Control=0x04
PLBA=4350
[Entry 3]
Session=1
Point=0x01
Control=0x04
PLBA=0
[Entry 4]
Session=1
Point=0x02
Control=0x00
PLBA=4650
[TRACK 1]
MODE=2
INDEX 1=0
[TRACK 2]
MODE=0
INDEX 0=4500
INDEX 1=4650
"""
CCD_ENTRIES_ONLY = "\n".join(
    CCD_WITH_TRACKS.split("\n")[: CCD_WITH_TRACKS.split("\n").index("[TRACK 1]")]
)


class CcdTests(unittest.TestCase):
    def test_tracks_and_indexes_become_a_cue_sheet(self):
        sheet = ccd.cue(ccd.tracks(CCD_WITH_TRACKS), "game.img")
        self.assertEqual(
            sheet,
            'FILE "game.img" BINARY\n'
            "  TRACK 01 MODE2/2352\n"
            "    INDEX 01 00:00:00\n"
            "  TRACK 02 AUDIO\n"
            "    INDEX 00 01:00:00\n"
            "    INDEX 01 01:02:00\n",
        )

    def test_without_track_sections_the_mode_comes_from_the_image(self):
        asked = []

        def mode_at(first: int) -> int:
            asked.append(first)
            return 1

        found = ccd.tracks(CCD_ENTRIES_ONLY, mode_at)
        self.assertEqual([(row["track"], row["mode"]) for row in found], [(1, 1), (2, 0)])
        self.assertEqual(asked, [0])
        self.assertEqual(found[1]["indexes"], {1: 4650})
        with self.assertRaisesRegex(ccd.CcdError, "no .img beside it"):
            ccd.tracks(CCD_ENTRIES_ONLY)

    def test_a_text_of_another_kind_is_refused(self):
        self.assertTrue(ccd.looks_like(b"\xef\xbb\xbf[CloneCD]\r\nVersion=3"))
        self.assertFalse(ccd.looks_like(b"[autorun]\nopen=setup.exe"))
        for text in ("[CloneCD]\nVersion=3\n", "no sections", "[TRACK 1]\nMODE=x\n"):
            with self.subTest(text), self.assertRaises(ccd.CcdError):
                ccd.tracks(text)

    def test_a_mode_that_is_no_cd_mode_is_refused(self):
        with self.assertRaisesRegex(ccd.CcdError, "mode 7"):
            ccd.cue([{"track": 1, "mode": 7, "indexes": {1: 0}}], "a.img")


# PS1 EBOOT


def bcd(value: int) -> int:
    return (value // 10) << 4 | value % 10


def toc_entry(kind: int, point: int, start: int = 0, last: tuple[int, int, int] = (0, 0, 0)) -> bytes:  # fmt: skip
    stamp = (start // 75 // 60, start // 75 % 60, start % 75)
    return bytes([kind, 0, point, *map(bcd, stamp), 0, *map(bcd, last)])


def make_psar_disc(image: bytes, disc_id: str, audio_from: int | None, lead_out: int) -> bytes:
    """One PSISOIMG0000 disc: the id, the table of contents, the block index, the blocks
    (compressed where that is smaller). `audio_from`: the sector a second, audio track starts."""
    out = bytearray(pbp.DATA_AT)
    out[:12] = pbp.SINGLE
    out[pbp.ID_AT : pbp.ID_AT + 11] = f"_{disc_id[:4]}_{disc_id[5:]}".encode()
    tracks = 2 if audio_from else 1
    frames = lead_out + pbp.PREGAP
    toc = toc_entry(0x41, 0xA0, last=(1, 0, 0)) + toc_entry(0x41, 0xA1, last=(tracks, 0, 0))
    toc += toc_entry(0x41, 0xA2, last=(frames // 75 // 60, frames // 75 % 60, frames % 75))
    toc += toc_entry(0x41, bcd(1), 0)
    if audio_from:
        toc += toc_entry(0x01, bcd(2), audio_from)
    out[pbp.TOC_AT : pbp.TOC_AT + len(toc)] = toc
    image += bytes(-len(image) % pbp.BLOCK)
    body, at = bytearray(), pbp.INDEX_AT
    for start in range(0, len(image), pbp.BLOCK):
        plain = image[start : start + pbp.BLOCK]
        squeeze = zlib.compressobj(9, zlib.DEFLATED, -15)
        packed = squeeze.compress(plain) + squeeze.flush()
        stored = packed if len(packed) < pbp.BLOCK else plain
        out[at : at + 8] = struct.pack("<II", len(body), len(stored))
        at += 32
        body += stored
    return bytes(out + body)


def make_pbp(discs: list[bytes]) -> bytes:
    head = pbp.MAGIC + struct.pack("<I", 0x10000) + struct.pack("<8I", *[0x28] * 7, 0x30)
    head = head.ljust(0x30, b"\0")
    if len(discs) == 1:
        return head + discs[0]
    psar = bytearray(0x400)
    psar[:16] = pbp.MULTI
    at = len(psar)
    for number, one in enumerate(discs):
        struct.pack_into("<I", psar, 0x200 + 4 * number, at)
        at += len(one) + (-len(one) % 0x8000)
    return head + bytes(psar) + b"".join(d + bytes(-len(d) % 0x8000) for d in discs)


def ps1_image(sectors: int, volume: int) -> bytes:
    """Raw Mode 2 sectors with an ISO 9660 volume descriptor in sector 16."""
    out = bytearray()
    for number in range(sectors):
        data = bytearray(os.urandom(64) + bytes(2048 - 64))
        if number == 16:
            data[:6] = b"\x01CD001"
            data[80:84] = struct.pack("<I", volume)
        whole = bytearray(cdsector.SYNC + bytes([0, 2, number, 2]) + bytes(8) + data + bytes(280))
        out += whole
    return bytes(out)


class PbpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def written(self, data: bytes) -> list[tuple[pbp.Disc, bytes, bool]]:
        path = self.dir / "EBOOT.PBP"
        path.write_bytes(data)
        out = []
        with path.open("rb") as f:
            for one in pbp.discs(f, len(data)):
                target = io.BytesIO()
                _, whole = pbp.write(f, one, target)
                out.append((one, target.getvalue(), whole))
        return out

    def test_a_disc_whose_blocks_reach_the_lead_out_is_written_whole(self):
        image = ps1_image(40, 30) + os.urandom(2352 * 10)  # ten sectors of audio after the data
        [(one, data, whole)] = self.written(make_pbp([make_psar_disc(image, "SLUS-01234", 40, 50)]))
        self.assertEqual((one.disc_id, one.lead_out, whole), ("SLUS-01234", 50, True))
        self.assertEqual(data, image)
        self.assertEqual(
            pbp.cue(one, "g.bin", whole),
            'FILE "g.bin" BINARY\n  TRACK 01 MODE2/2352\n    INDEX 01 00:00:00\n'
            "  TRACK 02 AUDIO\n    INDEX 01 00:00:40\n",
        )

    def test_audio_kept_another_way_leaves_the_data_track_alone(self):
        image = ps1_image(40, 30)
        [(one, data, whole)] = self.written(
            make_pbp([make_psar_disc(image, "SCES-00001", 40, 900)])
        )
        self.assertFalse(whole)
        self.assertEqual(data, image[: 30 * 2352])
        self.assertNotIn("AUDIO", pbp.cue(one, "g.bin", whole))

    def test_a_game_of_several_discs_gives_each_disc(self):
        first, second = ps1_image(20, 20), ps1_image(33, 33)
        found = self.written(
            make_pbp(
                [
                    make_psar_disc(first, "SLUS-00001", None, 20),
                    make_psar_disc(second, "SLUS-00002", None, 33),
                ]
            )
        )
        self.assertEqual([one.disc_id for one, _, _ in found], ["SLUS-00001", "SLUS-00002"])
        self.assertEqual([data for _, data, _ in found], [first, second])

    def test_an_index_that_is_not_plain_is_named_as_encrypted_and_refused(self):
        data = bytearray(make_pbp([make_psar_disc(ps1_image(20, 20), "SLUS-00001", None, 20)]))
        at = 0x30 + pbp.INDEX_AT
        data[at : at + 64] = os.urandom(64)
        with self.assertRaisesRegex(pbp.PbpError, "encrypted"):
            self.written(bytes(data))

    def test_a_pbp_of_a_psp_program_is_refused(self):
        data = pbp.MAGIC + struct.pack("<I", 0x10000) + struct.pack("<8I", *[0x28] * 7, 0x30)
        with self.assertRaisesRegex(pbp.PbpError, "no PS1 disc"):
            self.written(data.ljust(0x30, b"\0") + b"PSAR" + bytes(4096))


# CHD


def make_chd_header(tag: bytes | None = b"DVD ", data: bytes = b"\0", logical: int = 4096) -> bytes:
    """A version 5 header and one metadata entry behind it (no hunks: `info` reads no more)."""
    meta = chd.V5.size if tag else 0
    head = chd.V5.pack(
        chd.MAGIC, chd.V5.size, 5, b"zstd", b"zlib", bytes(4), bytes(4),
        logical, 0, meta, 4096, 2048, bytes(range(20)), bytes(range(20, 40)), bytes(20),
    )  # fmt: skip
    if not tag:
        return head
    return head + chd.ENTRY.pack(tag, 1 << 24 | len(data), 0) + data


class ChdTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def facts(self, data: bytes) -> dict:
        path = self.dir / "game.chd"
        path.write_bytes(data)
        return chd.read(path)

    def test_the_header_and_metadata_say_what_the_image_is(self):
        facts = self.facts(make_chd_header())
        self.assertEqual((facts["kind"], facts["chdman"], facts["extension"]), ("DVD", "extractdvd", ".iso"))  # fmt: skip
        self.assertEqual((facts["logical_bytes"], facts["hunk_bytes"], facts["unit_bytes"]), (4096, 4096, 2048))  # fmt: skip
        self.assertEqual(facts["compressors"], ["zstd", "zlib"])
        self.assertEqual(facts["data_sha1"], bytes(range(20)).hex())
        self.assertIsNone(facts["parent_sha1"])

    def test_each_kind_goes_to_its_chdman_command(self):
        track = b"TRACK:1 TYPE:MODE2_RAW SUBTYPE:NONE FRAMES:100 PREGAP:0\0"
        for tag, data, kind, command in (
            (b"CHT2", track, "CD", "extractcd"),
            (b"CHGD", track, "GD-ROM", "extractcd"),
            (b"GDDD", b"CYLS:1,HEADS:1,SECS:1,BPS:512\0", "hard disk", "extracthd"),
            (None, b"", "raw", "extractraw"),
        ):
            with self.subTest(kind):
                facts = self.facts(make_chd_header(tag, data))
                self.assertEqual((facts["kind"], facts["chdman"]), (kind, command))
        self.assertEqual(self.facts(make_chd_header(b"CHT2", track))["metadata"][0]["text"], track[:-1].decode())  # fmt: skip

    def test_a_cd_is_written_as_a_sheet_and_its_data_beside_it(self):
        facts = self.facts(make_chd_header(b"CHT2", b"TRACK:1\0"))
        command = chd.command("chdman", Path("game.chd"), facts, Path("out/game.cue"))
        self.assertEqual(command, ["chdman", "extractcd", "-i", "game.chd", "-o", "out/game.cue", "-ob", "out/game.bin"])  # fmt: skip

    def test_an_older_version_and_another_file_are_refused(self):
        old = bytearray(make_chd_header())
        old[12:16] = struct.pack(">I", 4)
        with self.assertRaisesRegex(chd.ChdError, "version 4"):
            self.facts(bytes(old))
        with self.assertRaisesRegex(chd.ChdError, "no MComprHD"):
            self.facts(b"RIFF" + bytes(200))

    def test_metadata_past_the_end_of_the_file_is_refused(self):
        with self.assertRaisesRegex(chd.ChdError, "past the end"):
            self.facts(make_chd_header()[: chd.V5.size])

    @unittest.skipUnless("REA_CHD_SAMPLE" in os.environ and shutil.which("chdman"), "set REA_CHD_SAMPLE")  # fmt: skip
    def test_a_real_chd_reads_as_chdman_reads_it(self):
        path = Path(os.environ["REA_CHD_SAMPLE"])
        said = subprocess.run(["chdman", "info", "-i", str(path)], capture_output=True, text=True, check=True).stdout  # fmt: skip
        facts = chd.read(path)
        self.assertIn(f"Logical size: {facts['logical_bytes']:,} bytes", said)
        self.assertIn(f"Data SHA1:    {facts['data_sha1']}", said)
        self.assertIn(f"SHA1:         {facts['sha1']}", said)


# The command


class Command(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def file(self, name: str, data: bytes) -> Path:
        path = self.dir / name
        path.write_bytes(data)
        return path

    def cli(self, *arguments: str, code: int = 0) -> tuple[str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            result = disc.main(["--caller-cwd", str(self.dir), *arguments])
        self.assertEqual(result, code, err.getvalue())
        return out.getvalue(), err.getvalue()

    def test_the_format_comes_from_the_bytes_not_the_name(self):
        packed, _ = ecm_of_a_disc()
        samples = {
            "chd": make_chd_header(),
            "cso": make_ciso(ISO),
            "ecm": packed,
            "pbp": make_pbp([make_psar_disc(ps1_image(20, 20), "SLUS-00001", None, 20)]),
            "ccd": CCD_WITH_TRACKS.encode(),
        }
        self.assertEqual(set(samples), {known.name for known in disc.FORMATS})
        for name, data in samples.items():
            with self.subTest(name):
                self.assertEqual(disc.identify(self.file("sample.dat", data)).name, name)

    def test_a_file_of_no_format_is_said_with_where_it_goes(self):
        self.file("game.iso", bytes(40000))
        _, err = self.cli("info", "game.iso", code=1)
        self.assertIn("not a packed disc image this command knows", err)
        self.assertIn("rea-suite unpack", err)

    def test_a_cso_is_converted_to_the_iso_and_never_written_over(self):
        self.file("game.cso", make_ciso(ISO))
        out, _ = self.cli("convert", "game.cso")
        self.assertIn("game.iso", out)
        self.assertEqual((self.dir / "game.iso").read_bytes(), ISO)
        _, err = self.cli("convert", "game.cso", code=1)
        self.assertIn("is there already", err)
        self.cli("convert", "game.cso", "--force")

    def test_info_gives_text_or_json(self):
        self.file("game.zso", make_ciso(ISO, b"ZISO"))
        out, _ = self.cli("info", "game.zso")
        self.assertRegex(out, r"format +ZSO")
        facts = json.loads(self.cli("info", "game.zso", "--json")[0])
        self.assertEqual((facts["iso_bytes"], facts["block_bytes"]), (len(ISO), 2048))

    def test_an_ecm_loses_its_extension_and_its_info_counts_the_sectors(self):
        packed, image = ecm_of_a_disc()
        self.file("game.bin.ecm", packed)
        facts = json.loads(self.cli("info", "game.bin.ecm", "--json")[0])
        self.assertEqual((facts["image_bytes"], facts["Mode 1 sectors"]), (len(image), 40))
        _, err = self.cli("convert", "game.bin.ecm")
        self.assertEqual((self.dir / "game.bin").read_bytes(), image)
        self.assertIn("no track list", err)

    def test_a_ccd_gets_a_sheet_that_names_the_image_beside_it(self):
        self.file("Game.ccd", CCD_ENTRIES_ONLY.encode())
        self.file("Game.img", sector(cdsector.MODE1, 0) * 3)
        self.cli("convert", "Game.ccd", "-o", "out/sheet.cue")
        sheet = (self.dir / "out" / "sheet.cue").read_text()
        self.assertIn('FILE "Game.img" BINARY', sheet)
        self.assertIn("TRACK 01 MODE1/2352", sheet)

    def test_a_pbp_of_two_discs_gives_a_sheet_and_an_image_each(self):
        first, second = ps1_image(20, 20), ps1_image(33, 33)
        discs = [make_psar_disc(first, "SLUS-00001", None, 20), make_psar_disc(second, "SLUS-00002", None, 33)]  # fmt: skip
        self.file("EBOOT.PBP", make_pbp(discs))
        out, _ = self.cli("info", "EBOOT.PBP")
        self.assertIn("SLUS-00002", out)
        self.cli("convert", "EBOOT.PBP", "-o", "game.cue")
        self.assertEqual((self.dir / "game (Disc 2).bin").read_bytes(), second)
        self.assertIn('FILE "game (Disc 1).bin"', (self.dir / "game (Disc 1).cue").read_text())

    def test_a_chd_goes_to_chdman_as_a_separate_program(self):
        self.file("game.chd", make_chd_header())
        done = subprocess.CompletedProcess([], 0, "", "")

        def fake(command, **_):
            Path(command[command.index("-o") + 1]).write_bytes(b"iso")
            return done

        with (
            patch.object(chd, "chdman", return_value="/usr/bin/chdman"),
            patch.object(subprocess, "run", side_effect=fake) as run,
        ):
            self.cli("convert", "game.chd")
        command = run.call_args.args[0]
        self.assertEqual(command[:2], ["/usr/bin/chdman", "extractdvd"])
        self.assertEqual(Path(command[command.index("-o") + 1]), self.dir / "game.iso")

    def test_without_chdman_info_works_and_convert_says_what_to_install(self):
        self.file("game.chd", make_chd_header())
        with patch.object(chd, "chdman", return_value=None):
            out, _ = self.cli("info", "game.chd")
            _, err = self.cli("convert", "game.chd", code=1)
        self.assertRegex(out, r"kind +DVD")
        self.assertIn("chdman is not installed (mame-tools)", err)

    def test_a_disc_id_with_an_escape_sequence_is_printed_as_text(self):
        data = bytearray(make_pbp([make_psar_disc(ps1_image(20, 20), "SLUS-00001", None, 20)]))
        data[0x30 + pbp.ID_AT + 1 : 0x30 + pbp.ID_AT + 5] = b"\x1b[2J"
        self.file("EBOOT.PBP", bytes(data))
        out, _ = self.cli("info", "EBOOT.PBP")
        self.assertNotIn("\x1b", out)
        self.assertIn("\\x1b", out)

    @unittest.skipUnless(shutil.which("chdman"), "chdman is not installed")
    def test_chdman_itself_converts_a_dvd_image_made_here(self):
        iso = self.file("made.iso", os.urandom(2048) * 4 + bytes(2048 * 28))
        made = self.dir / "made.chd"
        subprocess.run(["chdman", "createdvd", "-i", str(iso), "-o", str(made)], capture_output=True, check=True)  # fmt: skip
        facts = json.loads(self.cli("info", "made.chd", "--json")[0])
        self.assertEqual((facts["kind"], facts["logical_bytes"]), ("DVD", iso.stat().st_size))
        self.cli("convert", "made.chd", "-o", "back.iso")
        self.assertEqual((self.dir / "back.iso").read_bytes(), iso.read_bytes())


if __name__ == "__main__":
    unittest.main()
