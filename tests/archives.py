"""Writers of made-up archives for the tests: Deflate64, which Python can only read the name of, and small zips of it."""
from __future__ import annotations

import heapq
import struct
import zlib

_LEN = [(3 + i, 0) for i in range(8)] + [(11, 1), (13, 1), (15, 1), (17, 1), (19, 2), (23, 2), (27, 2), (31, 2), (35, 3), (43, 3),
        (51, 3), (59, 3), (67, 4), (83, 4), (99, 4), (115, 4), (131, 5), (163, 5), (195, 5), (227, 5), (3, 16)]
_DIST = []
for _i in range(32):
    _extra = 0 if _i < 4 else (_i >> 1) - 1
    _DIST.append((_DIST[-1][0] + (1 << _DIST[-1][1]) if _DIST else 1, _extra))
_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]


class _Bits:
    def __init__(self):
        self.out, self.hold, self.n = bytearray(), 0, 0

    def put(self, value: int, n: int) -> None:
        self.hold |= value << self.n
        self.n += n
        while self.n >= 8:
            self.out.append(self.hold & 255)
            self.hold >>= 8
            self.n -= 8

    def align(self) -> None:
        if self.n:
            self.put(0, 8 - self.n)


def _lengths(freq: list[int], most: int) -> list[int]:
    """Huffman code lengths of at most ``most`` bits."""
    freq = list(freq)
    while True:
        heap = [(f, i, (i,)) for i, f in enumerate(freq) if f]
        lengths = [0] * len(freq)
        if len(heap) == 1:
            lengths[heap[0][1]] = 1
            return lengths
        heapq.heapify(heap)
        while len(heap) > 1:
            a, b = heapq.heappop(heap), heapq.heappop(heap)
            for i in a[2] + b[2]:
                lengths[i] += 1
            heapq.heappush(heap, (a[0] + b[0], min(a[1], b[1]), a[2] + b[2]))
        if max(lengths) <= most:
            return lengths
        freq = [f and f // 2 + 1 for f in freq]


def _codes(lengths: list[int]) -> list[tuple[int, int]]:
    """Each symbol's code, already turned round, and its length."""
    code, out = 0, [(0, 0)] * len(lengths)
    for n in range(1, 16):
        for s, length in enumerate(lengths):
            if length == n:
                out[s] = (int(format(code, f"0{n}b")[::-1], 2), n)
                code += 1
        code <<= 1
    return out


def _matches(data: bytes) -> list[tuple[int, int]]:
    """The data as literals (byte, 0) and matches (length, distance), using the whole 64 KB window."""
    seen, out, at = {}, [], 0
    while at < len(data):
        key = data[at:at + 4]
        before = seen.get(key) if len(key) == 4 else None
        n = 0
        if before is not None and at - before <= 65536:
            while n < 65538 and at + n < len(data) and data[before + n] == data[at + n]:
                n += 1
        for i in range(at, min(at + max(n, 1), at + 64)):
            seen[data[i:i + 4]] = i
        if n >= 4:
            out.append((n, at - before))
            at += n
        else:
            out.append((data[at], 0))
            at += 1
    return out


def _place(table, value: int) -> int:
    if table is _LEN and 258 <= value:
        return 28
    return max(i for i, (base, _) in enumerate(table[:28] if table is _LEN else table) if base <= value)


def deflate64(data: bytes, kinds: str = "dynamic") -> bytes:
    """``kinds`` names the block types to use in turn: "stored", "fixed" and "dynamic", with a space between."""
    bits, tokens, wanted = _Bits(), _matches(data), kinds.split()
    size = 20000
    groups = [tokens[i:i + size] for i in range(0, len(tokens), size)] or [[]]
    at = 0
    for number, group in enumerate(groups):
        kind, last = wanted[number % len(wanted)], number == len(groups) - 1
        length = sum(n if d else 1 for n, d in group)
        if kind == "stored":
            parts = [data[i:min(i + 65535, at + length)] for i in range(at, at + length, 65535)] or [b""]
            for i, part in enumerate(parts):
                bits.put(int(last and i == len(parts) - 1), 1)
                bits.put(0, 2)
                bits.align()
                bits.out += struct.pack("<HH", len(part), len(part) ^ 0xFFFF) + part
            at += length
            continue
        at += length
        rows, lits, dists = [], [0] * 286, [0] * 32
        for n, d in group:
            if not d:
                rows.append((n, 0, 0, 0, 0, 0))
                lits[n] += 1
                continue
            a, b = _place(_LEN, n), _place(_DIST, d)
            rows.append((257 + a, n - _LEN[a][0], _LEN[a][1], b, d - _DIST[b][0], _DIST[b][1]))
            lits[257 + a] += 1
            dists[b] += 1
        lits[256] = 1
        bits.put(int(last), 1)
        if kind == "fixed":
            bits.put(1, 2)
            lit_codes, dist_codes = _codes([8] * 144 + [9] * 112 + [7] * 24 + [8] * 8), _codes([5] * 32)
        else:
            bits.put(2, 2)
            if not any(dists):
                dists[0] = 1
            a, b = _lengths(lits, 15), _lengths(dists, 15)
            packed, both = [], a + b
            i = 0
            while i < len(both):
                run = 1
                while i + run < len(both) and both[i + run] == both[i]:
                    run += 1
                if both[i] == 0 and run >= 11:
                    run = min(run, 138)
                    packed.append((18, run - 11, 7))
                elif both[i] == 0 and run >= 3:
                    packed.append((17, run - 3, 3))
                elif run >= 4:
                    run = min(run, 7)
                    packed += [(both[i], 0, 0), (16, run - 4, 2)]
                else:
                    run = 1
                    packed.append((both[i], 0, 0))
                i += run
            freq = [0] * 19
            for s, _, _ in packed:
                freq[s] += 1
            small = _lengths(freq, 7)
            bits.put(len(a) - 257, 5)
            bits.put(len(b) - 1, 5)
            bits.put(15, 4)
            for s in _ORDER:
                bits.put(small[s], 3)
            codes = _codes(small)
            for s, extra, n in packed:
                bits.put(*codes[s])
                bits.put(extra, n)
            lit_codes, dist_codes = _codes(a), _codes(b)
        for s, extra, n, d, far, m in rows:
            bits.put(*lit_codes[s])
            if s > 256:
                bits.put(extra, n)
                bits.put(*dist_codes[d])
                bits.put(far, m)
        bits.put(*lit_codes[256])
    bits.align()
    return bytes(bits.out)


def zip64(files: dict[str, bytes], kinds: str = "dynamic") -> bytes:
    """A zip whose files are packed with Deflate64 (method 9), as KAPE and Windows write large ones."""
    out, directory = bytearray(), bytearray()
    for name, data in files.items():
        packed, raw = deflate64(data, kinds), name.encode()
        fields = struct.pack("<HHHHHIIIHH", 21, 0x800, 9, 0, 0x5D8E, zlib.crc32(data), len(packed), len(data), len(raw), 0)
        directory += b"PK\x01\x02" + struct.pack("<H", 21) + fields + struct.pack("<HHHII", 0, 0, 0, 0, len(out)) + raw
        out += b"PK\x03\x04" + fields + raw + packed
    end = struct.pack("<HHHHIIH", 0, 0, len(files), len(files), len(directory), len(out), 0)
    return bytes(out + directory + b"PK\x05\x06" + end)
