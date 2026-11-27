"""LZX decompression (Microsoft's LZ77 + Huffman format of CAB files and Xbox 360 executables), with an
optional reference window: data preloaded at the window's end that matches may copy from, as the delta
streams of an XEX patch (`.xexp`) need.

  decompress(data, window_bits, out_length, reference=None) -> bytes

The format as Microsoft documents it ([MS-PATCH], "LZX DELTA Compression and Decompression", and the CAB
format's LZX description) and as libmspack's decoder behaves (its facts, not its code): 16-bit
little-endian words read from the most significant bit; a one-bit Intel E8 header at the start; blocks
of three kinds (verbatim, aligned offset, uncompressed), 24-bit block sizes, Huffman trees sent through a
pretree as length deltas against the previous block's; three repeated offsets; output in frames of 32 KiB,
after each of which the input is realigned to 16 bits. A malformed stream raises LzxError.

One implementation, pure Python; the interface stays the same if a faster one is added behind it.
"""

from __future__ import annotations

__all__ = ["LzxError", "decompress"]

FRAME = 32768
MIN_MATCH = 2
NUM_CHARS = 256
PRETREE_SIZE = 20
ALIGNED_SIZE = 8
LENGTH_SIZE = 249
MAX_BITS = 16
VERBATIM, ALIGNED, UNCOMPRESSED = 1, 2, 3
POSITION_SLOTS = {
    15: 30,
    16: 32,
    17: 34,
    18: 36,
    19: 38,
    20: 42,
    21: 50,
    22: 66,
    23: 98,
    24: 162,
    25: 290,
}
EXTRA_BITS = [0, 0] + [min(i // 2, 17) for i in range(288)]
POSITION_BASE = [0]
for _extra in EXTRA_BITS[:-1]:
    POSITION_BASE.append(POSITION_BASE[-1] + (1 << _extra))


class LzxError(ValueError):
    pass


class _Bits:
    """16-bit little-endian words, consumed from the top bit down. Reading past the end gives zeros,
    and `exhausted` says so, so a truncated stream fails instead of looping."""

    def __init__(self, data: bytes, at: int = 0):
        self.data, self.pos, self.buf, self.left = data, at, 0, 0

    def fill(self, need: int) -> None:
        while self.left < need:
            word = int.from_bytes(self.data[self.pos : self.pos + 2], "little")
            self.pos += 2
            self.buf = ((self.buf << 16) | word) & ((1 << 48) - 1)
            self.left += 16

    def peek(self, n: int) -> int:
        self.fill(n)
        return (self.buf >> (self.left - n)) & ((1 << n) - 1)

    def skip(self, n: int) -> None:
        self.left -= n

    def read(self, n: int) -> int:
        if n == 0:
            return 0
        v = self.peek(n)
        self.left -= n
        return v

    def realign(self) -> None:
        """Drop what is left of the current 16-bit word."""
        self.left -= self.left & 15

    @property
    def exhausted(self) -> bool:
        return self.pos - (self.left // 16) * 2 > len(self.data) + 2


class _Huffman:
    """A canonical Huffman code from code lengths, decoded length by length from one 16-bit peek."""

    def __init__(self, lengths: list[int], what: str):
        self.what = what
        self.count = [0] * (MAX_BITS + 1)
        for n in lengths:
            if n > MAX_BITS:
                raise LzxError(f"{what} tree: a code longer than {MAX_BITS} bits")
            self.count[n] += 1
        self.count[0] = 0
        self.symbols = [s for n in range(1, MAX_BITS + 1) for s, m in enumerate(lengths) if m == n]
        self.empty = not self.symbols
        first, code, index = [0] * (MAX_BITS + 1), 0, 0
        self.index = [0] * (MAX_BITS + 1)
        for n in range(1, MAX_BITS + 1):
            code = (code + self.count[n - 1]) << 1 if n > 1 else 0
            first[n] = code
            self.index[n] = index
            index += self.count[n]
        if not self.empty and code + self.count[MAX_BITS] > (1 << MAX_BITS):
            raise LzxError(f"{what} tree: the lengths oversubscribe the code space")
        self.first = first

    def read(self, bits: _Bits) -> int:
        if self.empty:
            raise LzxError(f"{self.what} tree: a symbol read from an empty tree")
        window = bits.peek(MAX_BITS)
        for n in range(1, MAX_BITS + 1):
            code = window >> (MAX_BITS - n)
            k = code - self.first[n]
            if 0 <= k < self.count[n]:
                bits.skip(n)
                return self.symbols[self.index[n] + k]
        raise LzxError(f"{self.what} tree: an invalid code")


def _read_lengths(bits: _Bits, lengths: list[int], first: int, last: int) -> None:
    """Code lengths first..last-1, sent through a pretree as deltas against the previous block's."""
    pre = _Huffman([bits.read(4) for _ in range(PRETREE_SIZE)], "pretree")
    i = first
    while i < last:
        z = pre.read(bits)
        if z == 17:
            run, value = 4 + bits.read(4), 0
        elif z == 18:
            run, value = 20 + bits.read(5), 0
        elif z == 19:
            run = 4 + bits.read(1)
            z = pre.read(bits)
            if z > 16:
                raise LzxError("pretree: a repeat of a repeat")
            value = (lengths[i] - z + 17) % 17
        else:
            run, value = 1, (lengths[i] - z + 17) % 17
        if i + run > last:
            raise LzxError("pretree: a run past the end of the tree")
        lengths[i : i + run] = [value] * run
        i += run


def decompress(
    data: bytes, window_bits: int, out_length: int, reference: bytes | None = None
) -> bytes:
    """out_length bytes from an LZX stream with a 2**window_bits window. `reference` (at most the
    window's size) sits at the window's end, where matches reaching before the output find it."""
    if window_bits not in POSITION_SLOTS:
        raise LzxError(f"a window of 2**{window_bits}: LZX takes 15..25")
    size = 1 << window_bits
    mask = size - 1
    main_size = NUM_CHARS + POSITION_SLOTS[window_bits] * 8
    window = bytearray(size)
    ref_size = len(reference or b"")
    if ref_size > size:
        raise LzxError("the reference data is larger than the window")
    if reference is not None:
        window[size - ref_size :] = reference
        # The window before the reference is zeros and counts as reference too (an XEX delta
        # stream may match into it, as libmspack allows when its whole window is reference data).
        ref_size = size
    bits = _Bits(data)
    out = bytearray()
    main_lengths, length_lengths = [0] * main_size, [0] * LENGTH_SIZE
    main = length = aligned = None
    r0 = r1 = r2 = 1
    intel_size = (bits.read(16) << 16) | bits.read(16) if bits.read(1) else 0
    block_type = block_length = remaining = 0
    pos = 0

    while pos < out_length:
        frame_end = min(out_length, pos + FRAME)
        while pos < frame_end:
            if remaining == 0:
                if block_type == UNCOMPRESSED and block_length & 1:
                    bits.pos += 1  # the pad byte after an odd-length uncompressed block
                block_type = bits.read(3)
                block_length = remaining = (bits.read(16) << 8) | bits.read(8)
                if block_type == ALIGNED:
                    aligned = _Huffman([bits.read(3) for _ in range(ALIGNED_SIZE)], "aligned")
                if block_type in (VERBATIM, ALIGNED):
                    _read_lengths(bits, main_lengths, 0, NUM_CHARS)
                    _read_lengths(bits, main_lengths, NUM_CHARS, main_size)
                    main = _Huffman(main_lengths, "main")
                    _read_lengths(bits, length_lengths, 0, LENGTH_SIZE)
                    length = _Huffman(length_lengths, "length")
                elif block_type == UNCOMPRESSED:
                    # Align to a byte: 1 to 16 bits (a whole word when none is buffered), then R0..R2.
                    if bits.left == 0:
                        bits.pos += 2
                    bits.pos -= (bits.left // 16) * 2
                    bits.buf = bits.left = 0
                    head = data[bits.pos : bits.pos + 12]
                    if len(head) < 12:
                        raise LzxError("an uncompressed block's header runs past the input")
                    r0, r1, r2 = (int.from_bytes(head[k : k + 4], "little") for k in (0, 4, 8))
                    bits.pos += 12
                else:
                    raise LzxError(f"block type {block_type}")
                if remaining == 0:
                    raise LzxError("a block of length 0")
            run = min(remaining, frame_end - pos)
            stop = pos + run
            if block_type == UNCOMPRESSED:
                chunk = data[bits.pos : bits.pos + run]
                if len(chunk) < run:
                    raise LzxError("an uncompressed block runs past the input")
                for b in chunk:
                    window[pos & mask] = b
                    pos += 1
                out += chunk
                bits.pos += run
                remaining -= run
                continue
            assert main is not None and length is not None
            while pos < stop:
                sym = main.read(bits)
                if sym < NUM_CHARS:
                    window[pos & mask] = sym
                    out.append(sym)
                    pos += 1
                    continue
                sym -= NUM_CHARS
                match_len = sym & 7
                if match_len == 7:
                    match_len += length.read(bits)
                match_len += MIN_MATCH
                slot = sym >> 3
                if slot > 2:
                    extra = EXTRA_BITS[slot]
                    if block_type == ALIGNED and extra >= 3:
                        assert aligned is not None
                        offset = (
                            POSITION_BASE[slot]
                            - 2
                            + (bits.read(extra - 3) << 3)
                            + aligned.read(bits)
                        )
                    elif extra:
                        offset = POSITION_BASE[slot] - 2 + bits.read(extra)
                    else:
                        offset = 1
                    r2, r1, r0 = r1, r0, offset
                elif slot == 0:
                    offset = r0
                elif slot == 1:
                    offset, r1, r0 = r1, r0, r1
                else:
                    offset, r2, r0 = r2, r0, r2
                if offset > size or (offset > pos and offset - pos > ref_size):
                    raise LzxError("a match reaches before the output and the reference data")
                if pos + match_len > frame_end:
                    raise LzxError("a match runs past the end of the frame")
                for _ in range(match_len):
                    b = window[(pos - offset) & mask]
                    window[pos & mask] = b
                    out.append(b)
                    pos += 1
            # A match may run into the next block of the same frame.
            remaining -= run + (pos - stop)
            if remaining < 0:
                raise LzxError("a match runs past the end of its block")
            if bits.exhausted:
                raise LzxError("the stream ends early")
        if block_type != UNCOMPRESSED:
            bits.realign()
    if intel_size:
        _undo_e8(out, intel_size)
    return bytes(out)


def _undo_e8(out: bytearray, file_size: int) -> None:
    """Undo the Intel E8 call translation, per 32 KiB frame, in the first 2**30 bytes."""
    for start in range(0, min(len(out), FRAME * 32768), FRAME):
        end = min(start + FRAME, len(out)) - 10
        i = start
        while i < end:
            if out[i] != 0xE8:
                i += 1
                continue
            absolute = int.from_bytes(out[i + 1 : i + 5], "little", signed=True)
            if -i <= absolute < file_size:
                relative = absolute - i if absolute >= 0 else absolute + file_size
                out[i + 1 : i + 5] = (relative & 0xFFFFFFFF).to_bytes(4, "little")
            i += 5
