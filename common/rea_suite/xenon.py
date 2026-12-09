"""A small interpreter for the Xbox 360's PowerPC (Xenon) user code, to run a title's own data
loaders on data of our choice.

  Memory()                      sparse big-endian memory, 64 KiB pages made on first touch
  CPU(memory).call(address)     runs from `address` until the function returns

It runs the integer subset that IW's zone loaders use (CoD2's default_mp.xex, 2026-12-09): loads,
stores, the arithmetic, logic, compare, rotate and branch forms, the 64-bit doubleword loads and
stores, rldicl and rldicr, and the cache and sync forms as no-ops (dcbz zeroes its line). Floats are
moved as bits only (lfs, stfs). Not modeled: the carry and overflow bits (XER), reservation loss
(stwcx. always succeeds), and the floating-point unit. An instruction outside the subset stops the
run with `Stop`, naming it and its address.

Hooks stand in for functions: `cpu.hooks[address] = f` calls f(cpu) instead of the function, with
the arguments in cpu.r[3...]; f's r3 is the result. A branch into an XEX import thunk that was not
patched (its word is the raw import record, 0x01xxxxxx or 0x02xxxxxx) returns 0 and is counted in
`cpu.imports`.
"""

from __future__ import annotations

M32 = 0xFFFFFFFF
M64 = 0xFFFFFFFFFFFFFFFF
PAGE_BITS = 16
PAGE = 1 << PAGE_BITS
RETURN = 0x7FFF0000  # the return address `call` plants; no code is there


class Memory:
    def __init__(self) -> None:
        self.pages: dict[int, bytearray] = {}

    def page(self, address: int) -> bytearray:
        p = self.pages.get(address >> PAGE_BITS)
        if p is None:
            p = self.pages[address >> PAGE_BITS] = bytearray(PAGE)
        return p

    def read(self, address: int, size: int) -> bytes:
        a = address & M32
        out = bytearray()
        while size:
            o = a & (PAGE - 1)
            k = min(size, PAGE - o)
            out += self.page(a)[o : o + k]
            a, size = a + k, size - k
        return bytes(out)

    def write(self, address: int, data: bytes) -> None:
        a = address & M32
        i = 0
        while i < len(data):
            o = (a + i) & (PAGE - 1)
            k = min(len(data) - i, PAGE - o)
            self.page(a + i)[o : o + k] = data[i : i + k]
            i += k

    def u8(self, address: int) -> int:
        a = address & M32
        return self.page(a)[a & (PAGE - 1)]

    def u16(self, address: int) -> int:
        return int.from_bytes(self.read(address, 2), "big")

    def u32(self, address: int) -> int:
        a = address & M32
        o = a & (PAGE - 1)
        if o <= PAGE - 4:
            return int.from_bytes(self.page(a)[o : o + 4], "big")
        return int.from_bytes(self.read(a, 4), "big")

    def w32(self, address: int, value: int) -> None:
        a = address & M32
        o = a & (PAGE - 1)
        if o <= PAGE - 4:
            self.page(a)[o : o + 4] = (value & M32).to_bytes(4, "big")
        else:
            self.write(a, (value & M32).to_bytes(4, "big"))

    def cstring(self, address: int, limit: int = 256) -> str:
        return self.read(address, limit).split(b"\0")[0].decode("latin-1")


def sx(value: int, bits: int) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def _rotl32(v: int, n: int) -> int:
    v &= M32
    return ((v << n) | (v >> (32 - n))) & M32 if n else v


def _mask32(mb: int, me: int) -> int:
    m, i = 0, mb
    while True:
        m |= 1 << (31 - i)
        if i == me:
            return m
        i = (i + 1) & 31


class Stop(Exception):
    """The run cannot go on: an instruction outside the subset, or the instruction limit."""


class CPU:
    def __init__(self, memory: Memory) -> None:
        self.m = memory
        self.r = [0] * 32
        self.f = [0] * 32  # bits of single floats
        self.cr = 0
        self.lr = 0
        self.ctr = 0
        self.pc = 0
        self.count = 0
        self.hooks: dict = {}
        self.imports: dict[int, int] = {}

    def _setcr(self, field: int, a: int, b: int, signed: bool) -> None:
        a, b = (sx(a, 32), sx(b, 32)) if signed else (a & M32, b & M32)
        bits = 8 if a < b else 4 if a > b else 2
        sh = 4 * (7 - field)
        self.cr = (self.cr & ~(0xF << sh)) | (bits << sh)

    def _cr0(self, v: int) -> None:
        self._setcr(0, v, 0, True)

    def _cond(self, bo: int, bi: int, use_ctr: bool) -> bool:
        ok = True
        if use_ctr and not bo & 4:
            self.ctr = (self.ctr - 1) & M64
            ok = (self.ctr != 0) ^ bool(bo & 2)
        if not bo & 16:
            ok = ok and ((self.cr >> (31 - bi)) & 1) == ((bo >> 3) & 1)
        return ok

    def call(self, address: int, limit: int = 100_000_000) -> int:
        """Run the function at `address` with the registers as they are; its r3."""
        saved = self.lr
        self.lr, self.pc = RETURN, address
        m, r = self.m, self.r
        while self.pc != RETURN:
            pc = self.pc
            hook = self.hooks.get(pc)
            if hook is not None:
                hook(self)
                self.pc = self.lr
                continue
            ins = m.u32(pc)
            self.count += 1
            if self.count > limit:
                raise Stop(f"the instruction limit ({limit}) at {pc:#x}")
            self.pc = pc + 4
            op, rd, ra, rb = ins >> 26, (ins >> 21) & 31, (ins >> 16) & 31, (ins >> 11) & 31
            simm, uimm = sx(ins, 16), ins & 0xFFFF
            base = r[ra] if ra else 0
            if op == 32:  # lwz
                r[rd] = m.u32(base + simm)
            elif op == 36:  # stw
                m.w32(base + simm, r[rd])
            elif op == 14:  # addi
                r[rd] = (base + simm) & M64
            elif op == 15:  # addis
                r[rd] = (base + (simm << 16)) & M64
            elif op == 16:  # bc
                if ins & 1:
                    self.lr = pc + 4
                if self._cond(rd, ra, True):
                    bd = sx(ins & 0xFFFC, 16)
                    self.pc = (bd if ins & 2 else pc + bd) & M32
            elif op == 18:  # b, bl
                li = sx(ins & 0x3FFFFFC, 26)
                if ins & 1:
                    self.lr = pc + 4
                self.pc = (li if ins & 2 else pc + li) & M32
            elif op == 19:
                xo = (ins >> 1) & 0x3FF
                if xo in (16, 528):  # bclr, bcctr
                    target = self.lr if xo == 16 else self.ctr
                    if ins & 1:
                        self.lr = pc + 4
                    if self._cond(rd, ra, xo == 16):
                        self.pc = target & M32 & ~3
                elif xo != 150:  # isync is a no-op
                    raise Stop(f"op 19/{xo} at {pc:#x}")
            elif op == 11:  # cmpi
                self._setcr(rd >> 2, r[ra], simm, True)
            elif op == 10:  # cmpli
                self._setcr(rd >> 2, r[ra], uimm, False)
            elif op == 21:  # rlwinm
                r[ra] = _rotl32(r[rd], rb) & _mask32((ins >> 6) & 31, (ins >> 1) & 31)
                if ins & 1:
                    self._cr0(r[ra])
            elif op == 20:  # rlwimi
                mk = _mask32((ins >> 6) & 31, (ins >> 1) & 31)
                r[ra] = (_rotl32(r[rd], rb) & mk) | (r[ra] & ~mk & M32)
            elif op == 24:  # ori
                r[ra] = r[rd] | uimm
            elif op == 25:  # oris
                r[ra] = r[rd] | (uimm << 16)
            elif op == 26:  # xori
                r[ra] = r[rd] ^ uimm
            elif op == 28:  # andi.
                r[ra] = r[rd] & uimm
                self._cr0(r[ra])
            elif op == 7:  # mulli
                r[rd] = (sx(r[ra], 64) * simm) & M64
            elif op == 8:  # subfic
                r[rd] = (simm - r[ra]) & M64
            elif op in (12, 13):  # addic, addic.
                r[rd] = (r[ra] + simm) & M64
                if op == 13:
                    self._cr0(r[rd])
            elif op in (33, 35):  # lwzu, lbzu
                a = (r[ra] + simm) & M64
                r[rd] = m.u32(a) if op == 33 else m.u8(a)
                r[ra] = a
            elif op == 37:  # stwu
                a = (r[ra] + simm) & M64
                m.w32(a, r[rd])
                r[ra] = a
            elif op == 34:  # lbz
                r[rd] = m.u8(base + simm)
            elif op == 38:  # stb
                m.write(base + simm, bytes([r[rd] & 0xFF]))
            elif op == 40:  # lhz
                r[rd] = m.u16(base + simm)
            elif op == 42:  # lha
                r[rd] = sx(m.u16(base + simm), 16) & M64
            elif op == 44:  # sth
                m.write(base + simm, (r[rd] & 0xFFFF).to_bytes(2, "big"))
            elif op == 48:  # lfs
                self.f[rd] = m.u32(base + simm)
            elif op == 52:  # stfs
                m.w32(base + simm, self.f[rd])
            elif op in (58, 62):  # ld, ldu; std, stdu
                a = (base + sx(ins & 0xFFFC, 16)) & M64
                if op == 58:
                    r[rd] = int.from_bytes(m.read(a, 8), "big")
                else:
                    m.write(a, (r[rd] & M64).to_bytes(8, "big"))
                if ins & 3 == 1:
                    r[ra] = a
            elif op == 30:  # rldicl, rldicr
                xo = (ins >> 2) & 7
                sh = rb | ((ins >> 1 & 1) << 5)
                mbe = ((ins >> 6) & 31) | (((ins >> 5) & 1) << 5)
                v = r[rd] & M64
                rot = ((v << sh) | (v >> (64 - sh))) & M64 if sh else v
                if xo == 0:
                    r[ra] = rot & (M64 >> mbe)
                elif xo == 1:
                    r[ra] = rot & (M64 << (63 - mbe)) & M64
                else:
                    raise Stop(f"op 30/{xo} at {pc:#x}")
            elif op == 31:
                self._op31(ins, pc, rd, ra, rb)
            elif op == 0 and ins >> 24 in (1, 2):  # an import thunk that was never patched
                self.imports[ins] = self.imports.get(ins, 0) + 1
                r[3] = 0
                self.pc = self.lr
            else:
                raise Stop(f"op {op} at {pc:#x} ({ins:08x})")
        self.lr = saved
        return r[3]

    def _op31(self, ins: int, pc: int, rd: int, ra: int, rb: int) -> None:
        m, r = self.m, self.r
        xo, rc = (ins >> 1) & 0x3FF, ins & 1
        ea = ((r[ra] if ra else 0) + r[rb]) & M64
        if xo == 266:  # add
            r[rd] = (r[ra] + r[rb]) & M64
            if rc:
                self._cr0(r[rd])
        elif xo == 40:  # subf
            r[rd] = (r[rb] - r[ra]) & M64
            if rc:
                self._cr0(r[rd])
        elif xo in (444, 28, 316, 124, 60):  # or, and, xor, nor, andc
            a, b = r[rd], r[rb]
            v = {444: a | b, 28: a & b, 316: a ^ b, 124: ~(a | b) & M64, 60: a & ~b & M64}[xo]
            r[ra] = v
            if rc:
                self._cr0(v)
        elif xo == 0:  # cmpw, cmpd
            if (ins >> 21) & 1:
                a, b = sx(r[ra], 64), sx(r[rb], 64)
                bits = 8 if a < b else 4 if a > b else 2
                sh = 4 * (7 - (rd >> 2))
                self.cr = (self.cr & ~(0xF << sh)) | (bits << sh)
            else:
                self._setcr(rd >> 2, r[ra], r[rb], True)
        elif xo == 32:  # cmplw
            self._setcr(rd >> 2, r[ra], r[rb], False)
        elif xo in (23, 20):  # lwzx, lwarx
            r[rd] = m.u32(ea)
        elif xo == 151:  # stwx
            m.w32(ea, r[rd])
        elif xo == 150:  # stwcx.: one thread, so the reservation always holds
            m.w32(ea, r[rd])
            self.cr = (self.cr & 0x0FFFFFFF) | 0x20000000
        elif xo == 279:  # lhzx
            r[rd] = m.u16(ea)
        elif xo == 407:  # sthx
            m.write(ea, (r[rd] & 0xFFFF).to_bytes(2, "big"))
        elif xo == 87:  # lbzx
            r[rd] = m.u8(ea)
        elif xo == 215:  # stbx
            m.write(ea, bytes([r[rd] & 0xFF]))
        elif xo in (922, 954, 986):  # extsh, extsb, extsw
            r[ra] = sx(r[rd], {922: 16, 954: 8, 986: 32}[xo]) & M64
            if rc:
                self._cr0(r[ra])
        elif xo == 824:  # srawi
            r[ra] = (sx(r[rd], 32) >> rb) & M64
        elif xo == 792:  # sraw
            r[ra] = (sx(r[rd], 32) >> min(r[rb] & 63, 31)) & M64
        elif xo == 24:  # slw
            s = r[rb] & 63
            r[ra] = (r[rd] << s) & M32 if s < 32 else 0
        elif xo == 536:  # srw
            s = r[rb] & 63
            r[ra] = (r[rd] & M32) >> s if s < 32 else 0
        elif xo == 235:  # mullw
            r[rd] = (sx(r[ra], 32) * sx(r[rb], 32)) & M64
        elif xo == 11:  # mulhwu
            r[rd] = ((r[ra] & M32) * (r[rb] & M32)) >> 32
        elif xo == 459:  # divwu
            b = r[rb] & M32
            r[rd] = (r[ra] & M32) // b if b else 0
        elif xo == 491:  # divw, rounded toward zero
            a, b = sx(r[ra], 32), sx(r[rb], 32)
            q = abs(a) // abs(b) if b else 0
            r[rd] = (q if (a < 0) == (b < 0) else -q) & M64
        elif xo == 104:  # neg
            r[rd] = (-r[ra]) & M64
        elif xo == 26:  # cntlzw
            r[ra] = 32 - (r[rd] & M32).bit_length()
        elif xo in (339, 467):  # mfspr, mtspr: LR and CTR
            spr = ((ins >> 16) & 31) | (((ins >> 11) & 31) << 5)
            if xo == 339:
                r[rd] = self.lr if spr == 8 else self.ctr if spr == 9 else 0
            elif spr == 8:
                self.lr = r[rd]
            elif spr == 9:
                self.ctr = r[rd]
        elif xo == 19:  # mfcr
            r[rd] = self.cr
        elif xo == 144:  # mtcrf, all fields
            self.cr = r[rd] & M32
        elif xo == 83:  # mfmsr: interrupts on
            r[rd] = 0x8000
        elif xo in (178, 146, 854, 278, 86, 54, 598, 470):  # mtmsrd, mtmsr, sync and cache hints
            pass
        elif xo == 1014:  # dcbz: zero the 128-byte line
            m.write(ea & ~127, bytes(128))
        else:
            raise Stop(f"op 31/{xo} at {pc:#x}")
