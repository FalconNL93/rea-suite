"""Which x86 instruction-set extensions a binary uses, and where: the ISA census.

  rea-suite census isa <binary> [--functions TSV] [--game G] [--top N] [--json]

For a 32- or 64-bit x86 PE or ELF file: the instructions of its code sections by extension
(base, CMOV, x87, MMX, 3DNow!, SSE to SSE4.2, SSE4a, AVX, AVX2, AVX-512, FMA, AES, SHA, BMI, RTM
and the rest Capstone names) and by mnemonic; the functions with the most SIMD instructions; the
CPU probes (each CPUID with its leaf and the feature bits the code after it tests, XGETBV, RDTSC,
RDTSCP); and the CPU vendor checks (the strings "GenuineIntel", "AuthenticAMD" and the other
vendors', where they are, the code that names them, and the code that compares with or stores
their four-byte parts as immediates). What a port reads from it: how much of the game a
translator's SIMD or x87 support has to cover before anything runs, and which paths depend on
the CPU or its vendor (a path a newer or another vendor's CPU takes, a timing loop on RDTSC).

How, and what it misses:

- A linear sweep of every executable section (Capstone, `skipdata` over what does not decode), not
  the code a disassembler or a recompiler reached. Data inside a code section (MSVC's jump and
  switch tables, padding) decodes as instructions too: a quarter more than a recompiler found in
  CoD2, and a switch table's `0f 10 11` reads as SSE. With a function table that gives sizes (or
  an ELF's symbols) only function bodies count, and the rest is reported apart
  (docs/PC-WIN32.md has the comparison with winrt's census on CoD2).
- The extension is Capstone's instruction group, the most specific one an instruction has. Where
  Capstone 5 gives none (palignr, pabs*, phadd*, the MMX forms of the SSSE3 instructions, fnstsw
  and a few other x87 control forms, popcnt, lzcnt, movbe, rdrand) a small table here names it.
  Capstone counts the MMX-register forms SSE added (pshufw, pminub, movntq) as MMX, and pause as
  SSE2 and fisttp as x87; we count pause as base and fisttp as SSE3.
- A CPUID's leaf is the last value written to EAX in the eight instructions before it, unknown
  when it came from memory (MSVC's __cpuid with a variable). The feature bits are the immediates
  of `test`, `and` and `bt` on the result registers, followed through moves and shifts, in the
  40 instructions after it on the fall-through path. Code that stores the registers and tests
  them elsewhere reports `stored` instead: follow that with `rea-suite pe refs` or Ghidra.
- Functions are named from --functions tables (PE: `rea-ghidra functions`, a port's table), else
  the x64 unwind table, else the PE heuristic of pefunctions.py (marked `~`); ELF from its
  symbol tables. A SIMD count per function is only as good as those starts.

The binary is read through `open_binary()`, which returns a `Code`: the executable ranges, the
file's bytes with their addresses, and a function lookup. A Mach-O reader would be one more
constructor there.
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import re
import struct
import sys
from collections import Counter, defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs, CsError

from rea_suite.text import printable

SCHEMA = "rea-isa-census/1"

# Capstone's groups, most specific first: an instruction counts under the first it has.
GROUPS = [
    ("avx512", "AVX-512"), ("avx2", "AVX2"), ("fma4", "FMA4"), ("fma", "FMA"), ("f16c", "F16C"),
    ("xop", "XOP"), ("avx", "AVX"), ("sha", "SHA"), ("aes", "AES"), ("pclmul", "PCLMUL"),
    ("sse4a", "SSE4a"), ("sse42", "SSE4.2"), ("sse41", "SSE4.1"), ("ssse3", "SSSE3"),
    ("sse3", "SSE3"), ("sse2", "SSE2"), ("sse1", "SSE"), ("3dnow", "3DNow!"), ("mmx", "MMX"),
    ("fpu", "x87"), ("rtm", "RTM"), ("hle", "HLE"), ("bmi2", "BMI2"), ("bmi", "BMI"),
    ("adx", "ADX"), ("tbm", "TBM"), ("sgx", "SGX"), ("fsgsbase", "FSGSBASE"), ("cmov", "CMOV"),
]  # fmt: skip
# SSSE3 instructions Capstone 5 puts in no group.
SSSE3_UNGROUPED = (
    "palignr", "pabsb", "pabsw", "pabsd", "phaddw", "phaddd", "phaddsw", "phsubw", "phsubd",
    "phsubsw", "pmaddubsw", "pmulhrsw", "psignb", "psignw", "psignd", "pshufb",
)  # fmt: skip
# Where Capstone 5 gives an instruction no ISA group, by mnemonic or (mnemonic, registers).
MNEMONICS = {
    **dict.fromkeys(SSSE3_UNGROUPED, "SSSE3"),
    "popcnt": "POPCNT",
    "lzcnt": "LZCNT",
    "movbe": "MOVBE",
    "rdrand": "RDRAND",
    "rdseed": "RDSEED",
    # SSE2's forms on XMM registers; their MMX forms are SSE's extensions to MMX
    ("pextrw", "xmm"): "SSE2",
    ("pinsrw", "xmm"): "SSE2",
    "cvtsd2si": "SSE2",
}
# Groups Capstone gives that we count otherwise: pause is a hint every x86 CPU runs, fisttp
# came with SSE3.
OVERRIDES = {"pause": "base", "fisttp": "SSE3"}
# Not SIMD: what the top functions leave out.
SCALAR = {"base", "CMOV", "x87", "POPCNT", "LZCNT", "MOVBE", "RDRAND", "RDSEED", "BMI", "BMI2"}

# CPUID feature bits a game is likely to test: (leaf, register) -> {bit: name}.
FEATURES = {
    (1, "edx"): {0: "FPU", 4: "TSC", 8: "CX8", 15: "CMOV", 23: "MMX", 24: "FXSR", 25: "SSE",
                 26: "SSE2", 28: "HTT"},
    (1, "ecx"): {0: "SSE3", 1: "PCLMULQDQ", 9: "SSSE3", 12: "FMA", 13: "CX16", 19: "SSE4.1",
                 20: "SSE4.2", 22: "MOVBE", 23: "POPCNT", 25: "AES", 26: "XSAVE", 27: "OSXSAVE",
                 28: "AVX", 29: "F16C", 30: "RDRAND", 31: "hypervisor"},
    (7, "ebx"): {3: "BMI1", 4: "HLE", 5: "AVX2", 8: "BMI2", 11: "RTM", 16: "AVX512F",
                 18: "RDSEED", 19: "ADX", 29: "SHA"},
    (7, "ecx"): {1: "AVX512VBMI", 8: "GFNI", 9: "VAES"},
    (0x80000001, "edx"): {11: "SYSCALL", 20: "NX", 22: "MMXEXT", 29: "LM", 30: "3DNOWEXT",
                          31: "3DNOW"},
    (0x80000001, "ecx"): {0: "LAHF-LM", 5: "LZCNT", 6: "SSE4A", 11: "XOP", 16: "FMA4"},
}  # fmt: skip
VENDORS = [
    "GenuineIntel", "AuthenticAMD", "HygonGenuine", "CentaurHauls", "VIA VIA VIA ",
    "CyrixInstead", "GenuineTMx86", "TransmetaCPU", "NexGenDriven", "RiseRiseRise",
    "SiS SiS SiS ", "UMC UMC UMC ", "Geode by NSC", "Microsoft Hv", "VMwareVMware",
    "KVMKVMKVM\0\0\0", "VBoxVBoxVBox",
]  # fmt: skip


def vendor_parts() -> dict[int, list[tuple[str, int]]]:
    """Each vendor string as CPUID returns it, four bytes a register: the immediates code compares
    with. A part can belong to two vendors ("Genu" is GenuineIntel's first, HygonGenuine's second);
    one with a zero byte (KVM's "M\\0\\0\\0") says nothing and is left out."""
    parts: dict[int, list[tuple[str, int]]] = defaultdict(list)
    for vendor in VENDORS:
        for at in range(0, 12, 4):
            part = vendor.encode("ascii")[at : at + 4]
            if all(0x20 <= b < 0x7F for b in part):
                parts[struct.unpack("<I", part)[0]].append((vendor.rstrip("\0"), at // 4))
    return parts


VENDOR_PARTS = vendor_parts()
PROBES = ("cpuid", "xgetbv", "rdtsc", "rdtscp")
HEX = re.compile(r"0x[0-9a-f]+|\b\d+\b")
REGS32 = {
    **{f"{p}{r}": f"e{r}" for r in ("ax", "bx", "cx", "dx") for p in ("e", "r")},
    **{r: f"e{r}" for r in ("ax", "bx", "cx", "dx")},
}
BYTE_REGS = {f"{r}l": (f"e{r}x", 0) for r in "abcd"} | {f"{r}h": (f"e{r}x", 8) for r in "abcd"}
# Instructions whose first operand is read, not written: they keep a register tracked.
READS_FIRST = {"test", "cmp", "bt", "push", "call", "jmp"}


@dataclass
class Code:
    """A binary as the census reads it: its executable ranges and how to name an address."""

    name: str
    format: str
    x64: bool
    base: int
    data: bytes
    ranges: list[tuple[str, int, bytes]]  # (section, VA, bytes)
    va_of_offset: Callable[[int], int | None]
    function_at: Callable[
        [int], tuple[int, str | None, str] | None
    ]  # VA -> (start VA, name, source)
    # The function lookup knows each function's size: only bytes inside a body are counted.
    bodies: bool = False


def open_binary(path: Path, tables: list[Path] | None = None, game: str | None = None) -> Code:
    data = Path(path).read_bytes()
    if data[:2] == b"MZ":
        return _pe(path, data, tables or [], game)
    if data[:4] == b"\x7fELF":
        if tables:
            raise ValueError(
                "--functions is read for PE files only; ELF names come from its symbols"
            )
        return _elf(path, data)
    raise ValueError("neither a PE nor an ELF file")


def _pe(path: Path, data: bytes, tables: list[Path], game: str | None) -> Code:
    from rea_suite import pefunctions
    from rea_suite.pemodel import Image

    image = Image(data, Path(path))
    if image.machine not in (0x14C, 0x8664):
        raise ValueError(f"PE machine {image.machine:#x} is not x86 or x64")
    if tables:
        image.functions = pefunctions.Functions.from_tables(image, tables, game)
    functions = pefunctions.of(image)

    def function_at(va: int):
        found = functions.at(va - image.base)
        return (image.va(found.start), found.name, found.source) if found else None

    def va_of_offset(offset: int):
        rva = image.rva_of_offset(offset)
        return None if rva is None else image.va(rva)

    ranges = [
        (s.name, image.va(s.rva), image.data[s.offset : s.offset + s.data_size])
        for s in image.code_sections()
    ]
    code = Code(
        Path(path).name, "PE", image.x64, image.base, data, ranges, va_of_offset, function_at
    )
    code.bodies = bool(tables) and bool(functions.sizes)
    return code


def _elf(path: Path, data: bytes) -> Code:
    """A little-endian ELF's executable sections (or PF_X segments) and its function symbols."""
    if data[4] not in (1, 2) or data[5] != 1:
        raise ValueError("only little-endian ELF files are read")
    x64 = data[4] == 2
    machine = struct.unpack_from("<H", data, 18)[0]
    if machine not in (3, 62):
        raise ValueError(f"ELF machine {machine} is not x86 or x86-64")
    if x64:
        phoff, shoff = struct.unpack_from("<QQ", data, 32)
        phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from("<5H", data, 54)
    else:
        phoff, shoff = struct.unpack_from("<II", data, 28)
        phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from("<5H", data, 42)
    sections = []  # (name index, type, flags, addr, offset, size, link, entsize)
    for i in range(shnum if shoff else 0):
        at = shoff + i * shentsize
        if x64:
            name, kind, flags, addr, offset, size, link, _info, _align, entsize = (
                struct.unpack_from("<IIQQQQIIQQ", data, at)
            )
        else:
            name, kind, flags, addr, offset, size, link, _info, _align, entsize = (
                struct.unpack_from("<10I", data, at)
            )
        sections.append((name, kind, flags, addr, offset, size, link, entsize))

    def section_name(index: int) -> str:
        if shstrndx >= len(sections):
            return ""
        table = sections[shstrndx][4]
        end = data.find(b"\0", table + index)
        return data[table + index : end].decode("ascii", "replace")

    ranges = [
        (section_name(s[0]), s[3], data[s[4] : s[4] + s[5]])
        for s in sections
        if s[2] & 0x4 and s[1] != 8 and s[5]  # SHF_EXECINSTR, not SHT_NOBITS
    ]
    mapped = [(s[4], s[3], s[5]) for s in sections if s[3] and s[1] != 8]
    if not ranges:  # no section headers: the executable PT_LOAD segments
        for i in range(phnum):
            at = phoff + i * phentsize
            if x64:
                kind, flags, offset, vaddr, _paddr, filesz = struct.unpack_from("<IIQQQQ", data, at)
            else:
                kind, offset, vaddr, _paddr, filesz, _memsz, flags = struct.unpack_from(
                    "<7I", data, at
                )
            if kind == 1:
                mapped.append((offset, vaddr, filesz))
                if flags & 1:
                    ranges.append((f"segment {i}", vaddr, data[offset : offset + filesz]))

    symbols: dict[int, tuple[str, int]] = {}
    for _name, kind, _flags, _addr, offset, size, link, entsize in sections:
        if kind not in (2, 11) or not entsize or link >= len(sections):  # SHT_SYMTAB, SHT_DYNSYM
            continue
        strings = sections[link][4]
        for at in range(offset, offset + size, entsize):
            if x64:
                st_name, info, _other, shndx, value, st_size = struct.unpack_from(
                    "<IBBHQQ", data, at
                )
            else:
                st_name, value, st_size, info, _other, shndx = struct.unpack_from(
                    "<IIIBBH", data, at
                )
            if info & 0xF == 2 and value and shndx:  # STT_FUNC, defined
                end = data.find(b"\0", strings + st_name)
                name = data[strings + st_name : end].decode("utf-8", "replace")
                if value not in symbols or (name and not symbols[value][0]):
                    symbols[value] = (name, st_size)
    starts = sorted(symbols)

    def function_at(va: int):
        index = bisect.bisect_right(starts, va) - 1
        if index < 0:
            return None
        start = starts[index]
        name, size = symbols[start]
        if size and va >= start + size:
            return None
        return start, name or None, "symbol"

    def va_of_offset(offset: int):
        for file_at, vaddr, size in mapped:
            if file_at <= offset < file_at + size:
                return vaddr + offset - file_at
        return None

    base = min((m[1] for m in mapped), default=0)
    code = Code(Path(path).name, "ELF", x64, base, data, ranges, va_of_offset, function_at)
    code.bodies = any(size for _name, size in symbols.values())
    return code


# --- the census ------------------------------------------------------------------------------


class Classifier:
    """An instruction's extension, decoded in full once per (mnemonic, register class, memory)."""

    def __init__(self, x64: bool):
        self.cs = Cs(CS_ARCH_X86, CS_MODE_64 if x64 else CS_MODE_32)
        self.cs.detail = True
        self.cache: dict[tuple, str] = {}

    @staticmethod
    def key(mnemonic: str, op_str: str) -> tuple:
        regs = "zmm" if "zmm" in op_str else "ymm" if "ymm" in op_str else ""
        regs = regs or ("xmm" if "xmm" in op_str else "mm" if re.search(r"\bmm\d", op_str) else "")
        return mnemonic, regs, "[" in op_str

    def extension(self, mnemonic: str, op_str: str, code: bytes, va: int) -> str:
        key = self.key(mnemonic, op_str)
        found = self.cache.get(key)
        if found is None:
            found = self._classify(mnemonic, key[1], code, va)
            self.cache[key] = found
        return found

    def _classify(self, mnemonic: str, regs: str, code: bytes, va: int) -> str:
        if mnemonic in OVERRIDES:
            return OVERRIDES[mnemonic]
        groups: set[str] = set()
        try:
            insn = next(self.cs.disasm(code, va, 1), None)
            if insn is not None:
                groups = {insn.group_name(g) for g in insn.groups}
        except CsError:
            pass
        for group, name in GROUPS:
            if group in groups:
                return name
        named = MNEMONICS.get((mnemonic, regs)) or MNEMONICS.get(mnemonic)
        if named:
            return named
        if mnemonic.startswith("f") and mnemonic not in ("fxsave", "fxrstor", "fxsave64"):
            return "x87"
        return {"zmm": "AVX-512", "ymm": "AVX", "xmm": "SSE (unclassified)", "mm": "MMX"}.get(
            regs, "base"
        )


@dataclass
class CpuidProbe:
    """One CPUID: its leaf from the code before it, the bits the code after it tests."""

    va: int
    leaf: int | None
    subleaf: int | None
    tracked: dict[str, tuple[str, int]] = field(
        default_factory=lambda: {r: (r, 0) for r in ("eax", "ebx", "ecx", "edx")}
    )
    bits: list[tuple[str, int]] = field(default_factory=list)
    stored: set[str] = field(default_factory=set)
    seen: int = 0

    def feed(self, mnemonic: str, op_str: str) -> bool:
        """One instruction after the CPUID; true when there is nothing more to follow."""
        self.seen += 1
        ops = [o.strip() for o in op_str.split(",")] if op_str else []
        dest = canon(ops[0]) if ops else None
        first = self._reg(ops[0]) if ops else None
        second = self._reg(ops[1]) if len(ops) > 1 else None
        imm = number(ops[1]) if len(ops) > 1 else None
        if mnemonic in ("test", "and", "bt") and first and imm is not None:
            out, shift = first
            if mnemonic == "bt":
                self.bits.append((out, imm + shift))
            else:
                self.bits += [(out, b + shift) for b in range(32) if imm >> b & 1]
        elif mnemonic in ("shr", "sar") and dest in self.tracked and imm is not None:
            out, shift = self.tracked[dest]
            self.tracked[dest] = (out, shift + imm)
        elif mnemonic == "mov" and ops and "[" in ops[0] and second:
            self.stored.add(second[0])
        elif mnemonic == "mov" and dest and second:
            self.tracked[dest] = second
        elif mnemonic == "call":  # the caller-saved registers are gone
            for reg in ("eax", "ecx", "edx"):
                self.tracked.pop(reg, None)
        elif dest and mnemonic not in READS_FIRST:
            self.tracked.pop(dest, None)
        if mnemonic in ("ret", "jmp", "cpuid") or self.seen >= 40:
            return True
        return not self.tracked

    def _reg(self, operand: str) -> tuple[str, int] | None:
        if operand in BYTE_REGS:
            reg, shift = BYTE_REGS[operand]
            found = self.tracked.get(reg)
            return (found[0], found[1] + shift) if found else None
        reg = canon(operand)
        return self.tracked.get(reg) if reg else None

    def as_json(self) -> dict:
        tests = []
        for out, bit in sorted(set(self.bits)):
            feature = FEATURES.get((self.leaf, out), {}).get(bit) if self.leaf is not None else None
            tests.append({"register": out, "bit": bit, "feature": feature})
        return {
            "leaf": None if self.leaf is None else f"{self.leaf:#x}",
            "subleaf": None if self.subleaf is None else f"{self.subleaf:#x}",
            "tests": tests,
            "stored": sorted(self.stored),
        }


def canon(operand: str) -> str | None:
    """A general register's 32-bit name (rax and eax are eax, r8 is r8d), else None."""
    if operand in REGS32:
        return REGS32[operand]
    if re.fullmatch(r"[re](si|di|bp|sp)", operand):
        return "e" + operand[1:]
    if re.fullmatch(r"r\d+d?", operand):
        return operand.rstrip("d") + "d"
    return None


def number(text: str) -> int | None:
    text = text.strip()
    try:
        return int(text, 16) if text.startswith("0x") else int(text)
    except ValueError:
        return None


def written(recent: deque, reg: str) -> int | None:
    """The immediate last written to a register in the recent instructions, else None."""
    for mnemonic, op_str in reversed(recent):
        ops = [o.strip() for o in op_str.split(",")]
        if canon(ops[0]) != reg:
            continue
        if mnemonic == "mov" and len(ops) == 2:
            return number(ops[1])
        if mnemonic == "xor" and len(ops) == 2 and canon(ops[1]) == reg:
            return 0
        return None
    return None


class Sweep:
    """One pass over the code: the counts, the probes and the vendor references it finds."""

    def __init__(self, code: Code):
        self.code = code
        self.classifier = Classifier(code.x64)
        self.by_ext: dict[str, Counter] = defaultdict(Counter)
        self.outside: Counter = Counter()  # by extension, outside every function body
        self.simd: dict[int, Counter] = defaultdict(Counter)  # function start (or -1) -> extensions
        self.names: dict[int, tuple[str | None, str]] = {}
        self.probes: dict[str, list] = {p: [] for p in PROBES}
        self.following: list[CpuidProbe] = []  # CPUIDs whose results are still being followed
        self.total = self.undecoded = 0
        self.strings = vendor_strings(code)
        self.targets = {va for found in self.strings.values() for va in found}
        self.string_refs: dict[int, list[int]] = defaultdict(list)
        self.immediates: list[tuple[str, int, int, str]] = []  # vendor, part, VA, instruction

    def run(self) -> Sweep:
        cs = Cs(CS_ARCH_X86, CS_MODE_64 if self.code.x64 else CS_MODE_32)
        cs.skipdata = True
        for _section, start, data in self.code.ranges:
            recent: deque = deque(maxlen=8)
            for va, size, mnemonic, op_str in cs.disasm_lite(data, start):
                if mnemonic == ".byte":
                    self.undecoded += size
                    continue
                self.total += 1
                self.count(va, mnemonic, op_str, data[va - start : va - start + 15])
                self.following = [p for p in self.following if not p.feed(mnemonic, op_str)]
                if mnemonic in self.probes:
                    self.probe(va, mnemonic, recent)
                if "0x" in op_str or "rip" in op_str:
                    self.constants(va, size, mnemonic, op_str)
                recent.append((mnemonic, op_str))
        return self

    def count(self, va: int, mnemonic: str, op_str: str, code: bytes) -> None:
        ext = self.classifier.extension(mnemonic, op_str, code, va)
        found = self.code.function_at(va) if self.code.bodies else None
        if self.code.bodies and found is None:
            self.outside[ext] += 1  # data in a code section, or code no table names
            return
        self.by_ext[ext][mnemonic] += 1
        if ext in SCALAR:
            return
        found = found or self.code.function_at(va)
        key = found[0] if found else -1
        self.simd[key][ext] += 1
        if found:
            self.names[key] = (found[1], found[2])

    def probe(self, va: int, mnemonic: str, recent: deque) -> None:
        site: dict = {"address": f"{va:#x}"}
        if mnemonic == "cpuid":
            leaf = written(recent, "eax")
            probe = CpuidProbe(va, leaf, written(recent, "ecx") if leaf == 7 else None)
            self.following.append(probe)
            site["probe"] = probe
        self.probes[mnemonic].append(site)

    def constants(self, va: int, size: int, mnemonic: str, op_str: str) -> None:
        for value in immediates_of(op_str):
            for vendor, part in VENDOR_PARTS.get(value, ()):
                self.immediates.append((vendor, part, va, f"{mnemonic} {op_str}"))
        for value in values(va, size, op_str):
            if value in self.targets:
                self.string_refs[value].append(va)


def census(code: Code) -> dict:
    """The rea-isa-census/1 document of one binary."""
    sweep = Sweep(code).run()

    def where(va: int) -> dict:
        found = code.function_at(va)
        return {
            "function": f"{found[0]:#x}" if found else None,
            "function_name": found[1] if found else None,
            "function_source": found[2] if found else None,
        }

    for sites in sweep.probes.values():
        for site in sites:
            site.update(where(int(site["address"], 16)))
            if "probe" in site:
                site.update(site.pop("probe").as_json())
    by_ext = sweep.by_ext
    extensions = sorted(by_ext, key=lambda e: (-sum(by_ext[e].values()), e))
    functions = sorted(sweep.simd.items(), key=lambda kv: (-sum(kv[1].values()), kv[0]))
    return {
        "schema": SCHEMA,
        "source": {
            "name": code.name,
            "sha256": hashlib.sha256(code.data).hexdigest(),
            "format": code.format,
            "x64": code.x64,
            "base": f"{code.base:#x}",
        },
        "producer": {"name": "rea-suite census isa", "method": "linear sweep (Capstone)"},
        "coverage": {
            "sections": [name for name, _va, _data in code.ranges],
            "code_bytes": sum(len(d) for _n, _v, d in code.ranges),
            "instructions": sweep.total,
            "undecoded_bytes": sweep.undecoded,
            "counted": "function bodies" if code.bodies else "every decoded instruction",
            "outside_functions": dict(sweep.outside.most_common()),
        },
        "extensions": [
            {
                "name": e,
                "count": sum(by_ext[e].values()),
                "mnemonics": dict(sorted(by_ext[e].items(), key=lambda kv: (-kv[1], kv[0]))),
            }
            for e in extensions
        ],
        "simd_functions": [
            {
                "function": None if start < 0 else f"{start:#x}",
                "function_name": sweep.names.get(start, (None, None))[0],
                "function_source": sweep.names.get(start, (None, None))[1],
                "simd": sum(counts.values()),
                "by_extension": dict(counts.most_common()),
            }
            for start, counts in functions
        ],
        "probes": sweep.probes,
        "vendors": vendor_checks(sweep, where),
    }


def vendor_checks(sweep: Sweep, where: Callable[[int], dict]) -> list[dict]:
    """Per vendor found: its strings with the code naming them, and the immediates of its parts."""
    found = []
    for vendor in VENDORS:
        vendor = vendor.rstrip("\0")
        imms = [i for i in sweep.immediates if i[0] == vendor]
        strings = sweep.strings.get(vendor, [])
        if not strings and not imms:
            continue
        refs = sweep.string_refs
        found.append(
            {
                "vendor": vendor,
                "strings": [
                    {"address": f"{va:#x}", "references": [f"{r:#x}" for r in refs[va]]}
                    for va in strings
                ],
                "immediates": [
                    {"address": f"{va:#x}", "part": part, "instruction": text} | where(va)
                    for _v, part, va, text in imms
                ],
            }
        )
    return found


def values(va: int, size: int, op_str: str) -> list[int]:
    """The numbers an instruction's operands hold (immediates, displacements), RIP-relative ones
    as the address they name."""
    if "rip" in op_str:
        found = re.search(r"rip ([+-]) (0x[0-9a-f]+|\d+)", op_str)
        if found:
            disp = number(found.group(2)) or 0
            return [va + size + (disp if found.group(1) == "+" else -disp)]
    return [n & 0xFFFFFFFF for n in (number(t) for t in HEX.findall(op_str)) if n is not None]


def immediates_of(op_str: str) -> list[int]:
    """The immediates of an instruction: its numbers outside a memory operand."""
    plain = re.sub(r"\[[^]]*\]", "", op_str)
    return [n & 0xFFFFFFFF for n in (number(t) for t in HEX.findall(plain)) if n is not None]


def vendor_strings(code: Code) -> dict[str, list[int]]:
    """Each vendor string's addresses in the file, as the image maps them (file offsets for
    bytes no section maps)."""
    found: dict[str, list[int]] = {}
    for vendor in VENDORS:
        raw = vendor.rstrip("\0").encode("ascii")
        at = code.data.find(raw)
        while at >= 0:
            va = code.va_of_offset(at)
            found.setdefault(vendor.rstrip("\0"), []).append(va if va is not None else at)
            at = code.data.find(raw, at + 1)
    return found


# --- output ----------------------------------------------------------------------------------


def function_text(row: dict) -> str:
    if row["function"] is None:
        return "-"
    mark = "~" if row["function_source"] == "heuristic" else ""
    name = f" {printable(row['function_name'], 120)}" if row["function_name"] else ""
    return f"{mark}{row['function']}{name}"


def report(doc: dict, top: int) -> list[str]:
    src, cov = doc["source"], doc["coverage"]
    head = (
        f"{printable(src['name'])}: {src['format']} {'x64' if src['x64'] else 'x86'}, "
        f"{cov['code_bytes']:,} code bytes in {', '.join(printable(s) for s in cov['sections'])}; "
        f"{cov['instructions']:,} instructions, {cov['undecoded_bytes']:,} bytes undecoded "
        "(linear sweep)"
    )
    lines = [head]
    if cov["outside_functions"]:
        left = ", ".join(f"{e} {n:,}" for e, n in cov["outside_functions"].items())
        lines.append(f"counted in function bodies only; outside them: {left}")
    lines += [
        "",
        "Extensions:",
    ]
    for ext in doc["extensions"]:
        listed = ", ".join(f"{m} {n:,}" for m, n in list(ext["mnemonics"].items())[:top])
        more = len(ext["mnemonics"]) - top
        lines.append(
            f"  {ext['name']:<10} {ext['count']:>10,}  {listed}{f', +{more}' if more > 0 else ''}"
        )
    if doc["simd_functions"]:
        lines += [
            "",
            f"Functions with the most SIMD instructions (of {len(doc['simd_functions'])}):",
        ]
        for row in doc["simd_functions"][:top]:
            exts = ", ".join(f"{e} {n}" for e, n in row["by_extension"].items())
            lines.append(f"  {row['simd']:>6}  {function_text(row)}  ({exts})")
    lines += ["", "CPU probes:"]
    for kind, sites in doc["probes"].items():
        lines.append(f"  {kind}: {len(sites)}")
        for site in sites[:top]:
            detail = ""
            if kind == "cpuid":
                tests = ", ".join(
                    f"{t['register']} bit {t['bit']}" + (f" {t['feature']}" if t["feature"] else "")
                    for t in site["tests"]
                )
                detail = f"  leaf {site['leaf'] or '?'}"
                detail += f".{site['subleaf']}" if site["subleaf"] else ""
                detail += f"; tests {tests}" if tests else ""
                detail += f"; stores {', '.join(site['stored'])}" if site["stored"] else ""
            lines.append(f"    {site['address']}  in {function_text(site)}{detail}")
    lines += ["", "CPU vendor checks:" if doc["vendors"] else "CPU vendor checks: none found"]
    for v in doc["vendors"]:
        lines.append(f"  {v['vendor']}")
        for s in v["strings"]:
            refs = ", ".join(s["references"]) or "no code names it"
            lines.append(f"    string at {s['address']}: {refs}")
        for i in v["immediates"]:
            lines.append(
                f"    part {i['part']} at {i['address']} in {function_text(i)}: {i['instruction']}"
            )
    return lines


def run(path: Path, tables: list[Path], game: str | None, top: int, as_json: bool) -> int:
    try:
        code = open_binary(path, tables, game)
    except (OSError, ValueError, struct.error) as exc:
        print(f"census isa: {path}: {exc}", file=sys.stderr)
        return 2
    doc = census(code)
    if as_json:
        print(json.dumps(doc, indent=1))
    else:
        print("\n".join(report(doc, top)))
    return 0


def add_parser(sub) -> None:
    c = sub.add_parser(
        "isa", help="x86 instruction-set extensions a PE or ELF uses, CPUID and vendor checks"
    )
    c.add_argument("binary", type=Path)
    c.add_argument(
        "--functions",
        action="append",
        default=[],
        type=Path,
        metavar="TSV",
        help="function starts and names for a PE (rea-ghidra functions, a port's table); repeatable",
    )
    c.add_argument("--game", help="only --functions rows whose `game` column is this")
    c.add_argument(
        "--top", type=int, default=12, help="mnemonics, functions and sites listed (default 12)"
    )
    c.add_argument("--json", action="store_true")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="rea-suite census isa", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)  # fmt: skip
    p.add_argument("--caller-cwd", type=Path, default=Path.cwd(), help=argparse.SUPPRESS)
    sub = p.add_subparsers(dest="command", required=True)
    add_parser(sub)
    args = p.parse_args(argv)
    return from_args(args)


def from_args(args) -> int:
    cwd = args.caller_cwd
    return run(cwd / args.binary, [cwd / t for t in args.functions], args.game, args.top, args.json)
