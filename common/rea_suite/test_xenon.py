"""xenon's interpreter on small hand-assembled programs."""

from __future__ import annotations

import struct
import unittest

from rea_suite import xenon

BASE = 0x82000000


def d(op: int, rt: int, ra: int, imm: int) -> int:
    return (op << 26) | (rt << 21) | (ra << 16) | (imm & 0xFFFF)


def x31(rt: int, ra: int, rb: int, xo: int, rc: int = 0) -> int:
    return (31 << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (xo << 1) | rc


def li(rt: int, v: int) -> int:
    return d(14, rt, 0, v)


def addi(rt: int, ra: int, v: int) -> int:
    return d(14, rt, ra, v)


def rlwinm(ra: int, rs: int, sh: int, mb: int, me: int) -> int:
    return (21 << 26) | (rs << 21) | (ra << 16) | (sh << 11) | (mb << 6) | (me << 1)


def cmpwi(crf: int, ra: int, v: int) -> int:
    return d(11, crf << 2, ra, v)


def bc(bo: int, bi: int, offset: int) -> int:
    return (16 << 26) | (bo << 21) | (bi << 16) | (offset & 0xFFFC)


def bl(offset: int) -> int:
    return (18 << 26) | (offset & 0x3FFFFFC) | 1


BLR = 0x4E800020
MFLR_R12 = 0x7D8802A6
MTLR_R12 = 0x7D8803A6


def run(words: list[int], **regs: int) -> xenon.CPU:
    mem = xenon.Memory()
    mem.write(BASE, struct.pack(f">{len(words)}I", *words))
    cpu = xenon.CPU(mem)
    cpu.r[1] = 0x70000000
    for name, value in regs.items():
        cpu.r[int(name[1:])] = value
    cpu.call(BASE, limit=10_000)
    return cpu


class XenonTest(unittest.TestCase):
    def test_arithmetic_and_rotate(self) -> None:
        cpu = run([li(3, -5), addi(4, 3, 7), rlwinm(5, 4, 4, 24, 31), BLR])
        self.assertEqual(cpu.r[3] & xenon.M32, 0xFFFFFFFB)
        self.assertEqual(cpu.r[4], 2)
        self.assertEqual(cpu.r[5], 0x20)

    def test_divw_rounds_toward_zero(self) -> None:
        cpu = run([li(3, -7), li(4, 2), x31(5, 3, 4, 491), BLR])
        self.assertEqual(xenon.sx(cpu.r[5], 32), -3)

    def test_loop_with_a_compare(self) -> None:
        # r3 = 0; r4 = 5; loop: r3 += r4; r4 -= 1; if r4 != 0 goto loop
        loop = [addi(3, 3, 0), x31(3, 3, 4, 266), addi(4, 4, -1), cmpwi(6, 4, 0)]
        cpu = run([li(3, 0), li(4, 5)] + loop[1:] + [bc(4, 26, -12), BLR])
        self.assertEqual(cpu.r[3], 15)

    def test_loads_and_stores(self) -> None:
        # stw -2 at 0(r1); lha r5, 2(r1); lhz r6, 2(r1); stb; lbz
        cpu = run(
            [li(3, -2), d(36, 3, 1, 0), d(42, 5, 1, 2), d(40, 6, 1, 2)]
            + [li(7, 0x1AB), d(38, 7, 1, 8), d(34, 8, 1, 8), BLR]
        )
        self.assertEqual(xenon.sx(cpu.r[5], 64), -2)
        self.assertEqual(cpu.r[6], 0xFFFE)
        self.assertEqual(cpu.r[8], 0xAB)

    def test_hook_and_a_call(self) -> None:
        # The function at BASE+0x20 is hooked; the caller adds 1 to its result.
        words = [MFLR_R12, d(36, 12, 1, -8), bl(0x18), addi(3, 3, 1), d(32, 12, 1, -8), MTLR_R12]
        words += [BLR, 0, 0]
        mem = xenon.Memory()
        mem.write(BASE, struct.pack(f">{len(words)}I", *words))
        cpu = xenon.CPU(mem)
        cpu.r[1] = 0x70000000
        cpu.hooks[BASE + 0x20] = lambda c: c.r.__setitem__(3, 41)
        self.assertEqual(cpu.call(BASE), 42)

    def test_an_unpatched_import_returns_zero(self) -> None:
        words = [MFLR_R12, d(36, 12, 1, -8), li(3, 9), bl(0x10), d(32, 12, 1, -8), MTLR_R12, BLR]
        words.append(0x01000125)
        self.assertEqual(run(words).r[3], 0)

    def test_an_unknown_instruction_stops(self) -> None:
        with self.assertRaisesRegex(xenon.Stop, "op 63"):
            run([63 << 26, BLR])

    def test_the_instruction_limit_stops(self) -> None:
        with self.assertRaisesRegex(xenon.Stop, "instruction limit"):
            run([(18 << 26) | 0])  # b . (itself)


if __name__ == "__main__":
    unittest.main()
