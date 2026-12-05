#!/usr/bin/env python3
"""keccak-kit: the whole Keccak family from one permutation, in pure Python.

    FIPS 202      SHA3-224/256/384/512, SHAKE128, SHAKE256
    SP 800-185    cSHAKE, KMAC, KMACXOF, TupleHash, ParallelHash (128 and 256)
    RFC 9861      TurboSHAKE128/256, KangarooTwelve (KT128, KT256)
    legacy        Keccak-256 with the pre-standard padding (the Ethereum hash)

Everything is built on one sponge, which absorbs and squeezes incrementally.
Standard library only. Educational: not constant-time, and far slower than C.
All lengths are in bytes.
"""
import sys

__all__ = [
    "keccak_p", "Sponge",
    "sha3_224", "sha3_256", "sha3_384", "sha3_512", "keccak256",
    "SHAKE128", "SHAKE256", "shake128", "shake256",
    "cSHAKE128", "cSHAKE256", "cshake128", "cshake256",
    "kmac128", "kmac256", "kmacxof128", "kmacxof256",
    "tuplehash128", "tuplehash256", "tuplehashxof128", "tuplehashxof256",
    "parallelhash128", "parallelhash256", "parallelhashxof128", "parallelhashxof256",
    "TurboSHAKE128", "TurboSHAKE256", "turboshake128", "turboshake256",
    "kt128", "kt256",
]

_MASK = (1 << 64) - 1


def _build_tables():
    """Derive the round constants and the rho/pi schedule from FIPS 202 itself.

    Round constants come from the LFSR of Algorithm 5 (x^8 + x^6 + x^5 + x^4 + 1).
    Rotation offsets are (t+1)(t+2)/2 along the pi orbit of lane (1, 0).
    A lane (x, y) lives at index x + 5*y.
    """
    rcs, r = [], 1
    for _ in range(24):
        rc = 0
        for j in range(7):
            r = ((r << 1) ^ ((r >> 7) * 0x71)) & 0xFF
            if r & 2:
                rc |= 1 << ((1 << j) - 1)
        rcs.append(rc)
    moves, x, y = [], 1, 0
    for t in range(24):
        src = x + 5 * y
        x, y = y, (2 * x + 3 * y) % 5
        moves.append((src, x + 5 * y, ((t + 1) * (t + 2) // 2) % 64))
    return tuple(rcs), tuple(moves)


_RC, _RHO_PI = _build_tables()


def keccak_p(lanes, rounds=24):
    """Keccak-p[1600, rounds] on a list of 25 lanes (64-bit ints). Returns a new list.

    rounds=24 is Keccak-f[1600]. Fewer rounds keep the LAST rounds, as FIPS 202
    section 3.4 defines, so rounds=12 is the TurboSHAKE permutation.
    """
    if not 0 <= rounds <= 24:
        raise ValueError("rounds must be between 0 and 24")
    a = list(lanes)
    if len(a) != 25:
        raise ValueError("the state is 25 lanes")
    for rc in _RC[24 - rounds:]:
        # theta: mix each column parity into the two neighbouring columns
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[x - 1] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & _MASK) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        # rho and pi: rotate each lane, then move it
        b = [a[0]] + [0] * 24
        for src, dst, rot in _RHO_PI:
            v = a[src]
            b[dst] = ((v << rot) | (v >> (64 - rot))) & _MASK
        # chi: the only non-linear step, row by row
        for y in range(0, 25, 5):
            b0, b1, b2, b3, b4 = b[y:y + 5]
            a[y] = b0 ^ (~b1 & b2)
            a[y + 1] = b1 ^ (~b2 & b3)
            a[y + 2] = b2 ^ (~b3 & b4)
            a[y + 3] = b3 ^ (~b4 & b0)
            a[y + 4] = b4 ^ (~b0 & b1)
        # iota: break the symmetry between rounds
        a[0] ^= rc
    return a


class Sponge:
    """A Keccak sponge with a byte rate, a padding suffix and a round count.

    absorb() any number of times, then squeeze() any number of times. Output
    is a stream: squeeze(a) + squeeze(b) equals squeeze(a + b) on a copy.

    `suffix` holds the domain-separation bits followed by the first padding
    bit: 0x06 for SHA-3, 0x1F for SHAKE, 0x04 for cSHAKE, 0x01 for legacy
    Keccak. For TurboSHAKE it is the caller's domain byte D.
    """

    __slots__ = ("_rate", "_suffix", "_rounds", "_lanes", "_buf", "_squeezing")

    def __init__(self, rate, suffix, rounds=24):
        if rate % 8 or not 0 < rate < 200:
            raise ValueError("rate must be a multiple of 8 bytes below 200")
        if not 0x01 <= suffix <= 0x7F:
            raise ValueError("suffix must be between 0x01 and 0x7F")
        self._rate, self._suffix, self._rounds = rate, suffix, rounds
        self._lanes = [0] * 25
        self._buf = bytearray()
        self._squeezing = False

    def _absorb_block(self, block):
        lanes = self._lanes
        for i in range(self._rate // 8):
            lanes[i] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        self._lanes = keccak_p(lanes, self._rounds)

    def _output_block(self):
        lanes = self._lanes
        return bytearray(b"".join(lanes[i].to_bytes(8, "little") for i in range(self._rate // 8)))

    def absorb(self, data):
        if self._squeezing:
            raise RuntimeError("cannot absorb after squeezing has started")
        buf, rate = self._buf, self._rate
        buf += data
        whole = len(buf) // rate
        for i in range(whole):
            self._absorb_block(buf[i * rate:(i + 1) * rate])
        del buf[:whole * rate]
        return self

    def squeeze(self, n):
        if n < 0:
            raise ValueError("output length cannot be negative")
        if not self._squeezing:
            used = len(self._buf)
            block = self._buf + bytes(self._rate - used)
            block[used] ^= self._suffix      # domain bits and first padding bit
            block[-1] ^= 0x80                # last padding bit of pad10*1
            self._absorb_block(block)
            self._buf = self._output_block()
            self._squeezing = True
        out = bytearray()
        while len(out) < n:
            if not self._buf:
                self._lanes = keccak_p(self._lanes, self._rounds)
                self._buf = self._output_block()
            take = min(n - len(out), len(self._buf))
            out += self._buf[:take]
            del self._buf[:take]
        return bytes(out)

    def copy(self):
        other = Sponge(self._rate, self._suffix, self._rounds)
        other._lanes, other._buf, other._squeezing = list(self._lanes), bytearray(self._buf), self._squeezing
        return other

    update, read = absorb, squeeze           # hashlib-style aliases


# ---- FIPS 202 -------------------------------------------------------------

def sha3_224(data): return Sponge(144, 0x06).absorb(data).squeeze(28)
def sha3_256(data): return Sponge(136, 0x06).absorb(data).squeeze(32)
def sha3_384(data): return Sponge(104, 0x06).absorb(data).squeeze(48)
def sha3_512(data): return Sponge(72, 0x06).absorb(data).squeeze(64)


def keccak256(data):
    """Keccak-256 with the original 0x01 padding (Ethereum). This is NOT SHA3-256."""
    return Sponge(136, 0x01).absorb(data).squeeze(32)


def SHAKE128(): return Sponge(168, 0x1F)
def SHAKE256(): return Sponge(136, 0x1F)
def shake128(data, n): return SHAKE128().absorb(data).squeeze(n)
def shake256(data, n): return SHAKE256().absorb(data).squeeze(n)


# ---- SP 800-185 -----------------------------------------------------------

def _enc(x):
    return x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")


def left_encode(x):
    b = _enc(x)
    return bytes([len(b)]) + b


def right_encode(x):
    b = _enc(x)
    return b + bytes([len(b)])


def encode_string(s):
    return left_encode(8 * len(s)) + bytes(s)


def bytepad(x, w):
    z = left_encode(w) + x
    return z + bytes(-len(z) % w)


def _cshake(rate, name, custom):
    if not name and not custom:              # SP 800-185 section 3.3: plain SHAKE
        return Sponge(rate, 0x1F)
    return Sponge(rate, 0x04).absorb(bytepad(encode_string(name) + encode_string(custom), rate))


def cSHAKE128(name=b"", custom=b""): return _cshake(168, name, custom)
def cSHAKE256(name=b"", custom=b""): return _cshake(136, name, custom)
def cshake128(data, n, name=b"", custom=b""): return cSHAKE128(name, custom).absorb(data).squeeze(n)
def cshake256(data, n, name=b"", custom=b""): return cSHAKE256(name, custom).absorb(data).squeeze(n)


def _kmac(rate, key, data, n, custom, xof):
    s = _cshake(rate, b"KMAC", custom).absorb(bytepad(encode_string(key), rate)).absorb(data)
    return s.absorb(right_encode(0 if xof else 8 * n)).squeeze(n)


def kmac128(key, data, n, custom=b""): return _kmac(168, key, data, n, custom, False)
def kmac256(key, data, n, custom=b""): return _kmac(136, key, data, n, custom, False)
def kmacxof128(key, data, n, custom=b""): return _kmac(168, key, data, n, custom, True)
def kmacxof256(key, data, n, custom=b""): return _kmac(136, key, data, n, custom, True)


def _tuplehash(rate, items, n, custom, xof):
    if isinstance(items, (bytes, bytearray, memoryview, str)):
        raise TypeError("TupleHash takes a sequence of byte strings, not one string")
    s = _cshake(rate, b"TupleHash", custom)
    for item in items:
        s.absorb(encode_string(item))
    return s.absorb(right_encode(0 if xof else 8 * n)).squeeze(n)


def tuplehash128(items, n, custom=b""): return _tuplehash(168, items, n, custom, False)
def tuplehash256(items, n, custom=b""): return _tuplehash(136, items, n, custom, False)
def tuplehashxof128(items, n, custom=b""): return _tuplehash(168, items, n, custom, True)
def tuplehashxof256(items, n, custom=b""): return _tuplehash(136, items, n, custom, True)


def _parallelhash(rate, data, block, n, custom, xof):
    if block <= 0:
        raise ValueError("block size must be positive")
    inner = 32 if rate == 168 else 64         # each block is hashed to 256 or 512 bits
    s = _cshake(rate, b"ParallelHash", custom).absorb(left_encode(block))
    count = 0
    for off in range(0, len(data), block):
        s.absorb(Sponge(rate, 0x1F).absorb(data[off:off + block]).squeeze(inner))
        count += 1
    return s.absorb(right_encode(count) + right_encode(0 if xof else 8 * n)).squeeze(n)


def parallelhash128(data, block, n, custom=b""): return _parallelhash(168, data, block, n, custom, False)
def parallelhash256(data, block, n, custom=b""): return _parallelhash(136, data, block, n, custom, False)
def parallelhashxof128(data, block, n, custom=b""): return _parallelhash(168, data, block, n, custom, True)
def parallelhashxof256(data, block, n, custom=b""): return _parallelhash(136, data, block, n, custom, True)


# ---- RFC 9861 -------------------------------------------------------------

def TurboSHAKE128(domain=0x1F): return Sponge(168, domain, rounds=12)
def TurboSHAKE256(domain=0x1F): return Sponge(136, domain, rounds=12)
def turboshake128(data, n, domain=0x1F): return TurboSHAKE128(domain).absorb(data).squeeze(n)
def turboshake256(data, n, domain=0x1F): return TurboSHAKE256(domain).absorb(data).squeeze(n)


def length_encode(x):
    b = x.to_bytes((x.bit_length() + 7) // 8, "big")     # zero encodes as no digits at all
    return b + bytes([len(b)])


_KT_CHUNK = 8192


def _kt(rate, cv_len, data, n, custom):
    s = bytes(data) + bytes(custom) + length_encode(len(custom))
    if len(s) <= _KT_CHUNK:
        return Sponge(rate, 0x07, 12).absorb(s).squeeze(n)
    final = Sponge(rate, 0x06, 12).absorb(s[:_KT_CHUNK]).absorb(b"\x03" + bytes(7))
    leaves = 0
    for off in range(_KT_CHUNK, len(s), _KT_CHUNK):
        final.absorb(Sponge(rate, 0x0B, 12).absorb(s[off:off + _KT_CHUNK]).squeeze(cv_len))
        leaves += 1
    return final.absorb(length_encode(leaves) + b"\xff\xff").squeeze(n)


def kt128(data, n, custom=b""): return _kt(168, 32, data, n, custom)
def kt256(data, n, custom=b""): return _kt(136, 64, data, n, custom)


# ---- command line ---------------------------------------------------------

_FIXED = {"sha3-224": sha3_224, "sha3-256": sha3_256, "sha3-384": sha3_384,
          "sha3-512": sha3_512, "keccak-256": keccak256}
_XOF = {"shake128": (shake128, 32), "shake256": (shake256, 64),
        "turboshake128": (turboshake128, 32), "turboshake256": (turboshake256, 64)}
_CUSTOM = {"cshake128": (cshake128, 32), "cshake256": (cshake256, 64),
           "kt128": (kt128, 32), "kt256": (kt256, 64)}
_KEYED = {"kmac128": (kmac128, 32), "kmac256": (kmac256, 64)}


def main(argv=None):
    import argparse
    names = sorted([*_FIXED, *_XOF, *_CUSTOM, *_KEYED])
    p = argparse.ArgumentParser(prog="keccak_kit.py", description="Hash a file or stdin with a Keccak-family function.")
    p.add_argument("algorithm", choices=names, metavar="ALGORITHM", help=", ".join(names))
    p.add_argument("file", nargs="?", help="file to hash (default: stdin)")
    p.add_argument("-n", "--length", type=int, help="output bytes for the variable-length functions")
    p.add_argument("--custom", default="", help="customization string (cshake, kt, kmac)")
    p.add_argument("--key", help="key as hex (kmac only)")
    a = p.parse_args(argv)
    alg, custom = a.algorithm, a.custom.encode()
    if a.length is not None and (alg in _FIXED or a.length < 0):
        p.error("-n needs a variable-length function and a length of zero or more")
    if (a.key is not None) != (alg in _KEYED):
        p.error("--key is required for kmac and not accepted elsewhere")
    if custom and alg not in _CUSTOM and alg not in _KEYED:
        p.error("--custom only applies to cshake, kt and kmac")
    if a.file:
        with open(a.file, "rb") as f:
            data = f.read()
    else:
        data = sys.stdin.buffer.read()
    if alg in _FIXED:
        out = _FIXED[alg](data)
    elif alg in _XOF:
        fn, default = _XOF[alg]
        out = fn(data, default if a.length is None else a.length)
    elif alg in _CUSTOM:
        fn, default = _CUSTOM[alg]
        out = fn(data, default if a.length is None else a.length, custom=custom)
    else:
        fn, default = _KEYED[alg]
        try:
            key = bytes.fromhex(a.key)
        except ValueError:
            p.error("--key must be hex")
        out = fn(key, data, default if a.length is None else a.length, custom=custom)
    print(f"{out.hex()}  {a.file or '-'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
