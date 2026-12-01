"""The ISA census (isacensus.py) on synthetic PE and ELF images: extensions, the bits a CPUID
probe tests, and vendor checks."""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from rea_suite import isacensus, samples

# Leaf 1, then the SSE bit in EDX and the SSE3 bit in ECX.
PROBE_LEAF1 = bytes.fromhex("b801000000 0fa2 f7c200000002 0fbae100 c3".replace(" ", ""))
# Leaf 0, compared with "Genu" (GenuineIntel's first part).
PROBE_VENDOR = bytes.fromhex("31c0 0fa2 81fb47656e75 c3".replace(" ", ""))
# Leaf 1 stored away; EDX shifted and tested in its low byte (SSE2), ECX stored.
PROBE_SHIFT = bytes.fromhex("b801000000 0fa2 894dfc c1ea1a f6c201 c3".replace(" ", ""))
SIMD = bytes.fromhex(
    "0f2800"  # movaps xmm0, [eax]     SSE
    "0f59c1"  # mulps xmm0, xmm1       SSE
    "660f58c1"  # addpd xmm0, xmm1     SSE2
    "0fefc0"  # pxor mm0, mm0          MMX
    "0f77"  # emms                     MMX
    "d9e8"  # fld1                     x87
    "dfe0"  # fnstsw ax                x87 (no Capstone group)
    "660f3a0fc101"  # palignr          SSSE3 (no Capstone group)
    "0f31"  # rdtsc
    "f390"  # pause                    base
    "0f44c1"  # cmove eax, ecx         CMOV
    "c3"
)


def functions_tsv(starts: dict[int, int]) -> str:
    return "entry\tsize\tname\n" + "".join(
        f"{va:x}\t{size}\tf_{va:x}\n" for va, size in starts.items()
    )


class Pe(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        pad = b"\xcc" * 16
        self.text = PROBE_LEAF1 + pad + PROBE_VENDOR + pad + PROBE_SHIFT + pad + SIMD
        # The code names GenuineIntel's string in .rdata (section 2, RVA 0x2000).
        refer = bytes.fromhex("a1") + struct.pack("<I", 0x402000) + b"\xc3"
        self.text += pad + refer
        self.path = Path(self.dir.name) / "game.exe"
        self.path.write_bytes(
            samples.pe([(".text", self.text), (".rdata", b"GenuineIntel\0AuthenticAMD\0")])
        )
        self.doc = isacensus.census(isacensus.open_binary(self.path))

    def extensions(self, doc: dict | None = None) -> dict[str, dict]:
        return {e["name"]: e for e in (doc or self.doc)["extensions"]}

    def test_each_instruction_counts_under_its_extension(self) -> None:
        found = self.extensions()
        self.assertEqual(found["SSE"]["mnemonics"], {"movaps": 1, "mulps": 1})
        self.assertEqual(found["SSE2"]["mnemonics"], {"addpd": 1})
        self.assertEqual(found["MMX"]["mnemonics"], {"emms": 1, "pxor": 1})
        self.assertEqual(found["x87"]["mnemonics"], {"fld1": 1, "fnstsw": 1})
        self.assertEqual(found["SSSE3"]["mnemonics"], {"palignr": 1})
        self.assertEqual(found["CMOV"]["mnemonics"], {"cmove": 1})
        self.assertIn("pause", found["base"]["mnemonics"])

    def test_a_cpuid_says_its_leaf_and_the_features_tested(self) -> None:
        sites = self.doc["probes"]["cpuid"]
        self.assertEqual(len(sites), 3)
        leaf1, vendor, shifted = sites
        self.assertEqual(leaf1["leaf"], "0x1")
        self.assertEqual(
            [(t["register"], t["bit"], t["feature"]) for t in leaf1["tests"]],
            [("ecx", 0, "SSE3"), ("edx", 25, "SSE")],
        )
        self.assertEqual(vendor["leaf"], "0x0")
        self.assertEqual(shifted["stored"], ["ecx"])
        self.assertEqual([t["feature"] for t in shifted["tests"]], ["SSE2"])

    def test_rdtsc_sites_are_listed(self) -> None:
        self.assertEqual(len(self.doc["probes"]["rdtsc"]), 1)

    def test_vendor_strings_and_immediates_are_found(self) -> None:
        vendors = {v["vendor"]: v for v in self.doc["vendors"]}
        intel = vendors["GenuineIntel"]
        self.assertEqual(intel["strings"][0]["address"], "0x402000")
        self.assertEqual(len(intel["strings"][0]["references"]), 1)
        self.assertEqual([i["part"] for i in intel["immediates"]], [0])
        self.assertEqual(vendors["AuthenticAMD"]["strings"][0]["references"], [])

    def test_function_bodies_leave_out_the_bytes_between_them(self) -> None:
        start = 0x401000 + len(self.text) - len(SIMD) - 22
        table = Path(self.dir.name) / "functions.tsv"
        table.write_text(functions_tsv({start: len(SIMD)}))
        doc = isacensus.census(isacensus.open_binary(self.path, [table]))
        self.assertEqual(doc["coverage"]["counted"], "function bodies")
        self.assertEqual(self.extensions(doc)["SSE"]["count"], 2)
        self.assertNotIn("x87", doc["coverage"]["outside_functions"])
        self.assertEqual(doc["simd_functions"][0]["function_name"], f"f_{start:x}")

    def test_an_x64_probe_reads_its_subleaf(self) -> None:
        code = bytes.fromhex("b807000000 31c9 0fa2 0fbae305 c5f877 c3".replace(" ", ""))
        path = Path(self.dir.name) / "game64.exe"
        path.write_bytes(samples.pe([(".text", code)], x64=True, base=0x140000000))
        doc = isacensus.census(isacensus.open_binary(path))
        site = doc["probes"]["cpuid"][0]
        self.assertEqual((site["leaf"], site["subleaf"]), ("0x7", "0x0"))
        self.assertEqual([t["feature"] for t in site["tests"]], ["AVX2"])
        self.assertEqual(self.extensions(doc)["AVX"]["mnemonics"], {"vzeroupper": 1})


def elf32(text: bytes, symbols: list[tuple[str, int, int]], at: int = 0x8048000) -> bytes:
    """An ELF32 for i386 with .text at `at`, a symbol table and its strings."""
    strtab = b"\0" + b"".join(name.encode() + b"\0" for name, _o, _s in symbols)
    syms = b"\0" * 16
    name_at = 1
    for name, offset, size in symbols:
        syms += struct.pack("<IIIBBH", name_at, at + offset, size, 0x12, 0, 1)  # FUNC, GLOBAL
        name_at += len(name) + 1
    shstr = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
    body = [text, syms, strtab, shstr]
    offsets, place = [], 52
    for part in body:
        offsets.append(place)
        place += len(part)
    shoff = place
    header = b"\x7fELF\x01\x01\x01" + b"\0" * 9
    header += struct.pack("<HHIIIIIHHHHHH", 2, 3, 1, at, 0, shoff, 0, 52, 0, 0, 40, 5, 4)
    sections = b"\0" * 40
    sections += struct.pack("<10I", 1, 1, 6, at, offsets[0], len(text), 0, 0, 16, 0)
    sections += struct.pack("<10I", 7, 2, 0, 0, offsets[1], len(syms), 3, 1, 4, 16)
    sections += struct.pack("<10I", 15, 3, 0, 0, offsets[2], len(strtab), 0, 0, 1, 0)
    sections += struct.pack("<10I", 23, 3, 0, 0, offsets[3], len(shstr), 0, 0, 1, 0)
    return header + b"".join(body) + sections


class Elf(unittest.TestCase):
    def test_an_elf_is_read_with_its_symbols(self) -> None:
        text = PROBE_LEAF1 + b"\x00" * 8 + SIMD
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "game"
            path.write_bytes(
                elf32(
                    text,
                    [("probe", 0, len(PROBE_LEAF1)), ("skin", len(PROBE_LEAF1) + 8, len(SIMD))],
                )
            )
            doc = isacensus.census(isacensus.open_binary(path))
        self.assertEqual(doc["source"]["format"], "ELF")
        self.assertEqual(doc["coverage"]["counted"], "function bodies")
        self.assertEqual(doc["probes"]["cpuid"][0]["function_name"], "probe")
        self.assertEqual(doc["simd_functions"][0]["function_name"], "skin")
        self.assertIn("base", doc["coverage"]["outside_functions"])  # the zero padding

    def test_another_file_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "data.bin"
            path.write_bytes(b"\0" * 64)
            with self.assertRaises(ValueError):
                isacensus.open_binary(path)


if __name__ == "__main__":
    unittest.main()
