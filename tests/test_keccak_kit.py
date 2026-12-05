"""Tests for keccak-kit. Standard library only; runs offline.

    python3 -m unittest discover -s tests -v

Set KECCAK_KIT_FULL=1 to also run the four 24 MB RFC 9861 vectors (about a minute).
"""
import hashlib
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import keccak_kit as k  # noqa: E402

FULL = os.environ.get("KECCAK_KIT_FULL") == "1"

# The 24 round constants as the Keccak team publishes them (keccak.team, specifications
# summary) and the rho offsets of FIPS 202 Table 2, reduced mod 64. The module derives
# both from the FIPS 202 formulas; these typed-in tables are the independent copy.
FIPS202_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
FIPS202_RHO = {  # (x, y): offset mod 64
    (0, 0): 0, (1, 0): 1, (2, 0): 62, (3, 0): 28, (4, 0): 27,
    (0, 1): 36, (1, 1): 44, (2, 1): 6, (3, 1): 55, (4, 1): 20,
    (0, 2): 3, (1, 2): 10, (2, 2): 43, (3, 2): 25, (4, 2): 39,
    (0, 3): 41, (1, 3): 45, (2, 3): 15, (3, 3): 21, (4, 3): 8,
    (0, 4): 18, (1, 4): 2, (2, 4): 61, (3, 4): 56, (4, 4): 14,
}


def ptn(n):
    """RFC 9861 test pattern: 00 01 ... FA repeated, cut to n bytes."""
    return bytes(i % 251 for i in range(n))


class Tables(unittest.TestCase):
    def test_round_constants_match_fips202(self):
        self.assertEqual(list(k._RC), FIPS202_RC)

    def test_rho_offsets_and_pi_moves_match_fips202(self):
        self.assertEqual(len(k._RHO_PI), 24)
        seen = set()
        for src, dst, rot in k._RHO_PI:
            x, y = src % 5, src // 5
            self.assertEqual(rot, FIPS202_RHO[(x, y)])
            self.assertEqual(dst, y + 5 * ((2 * x + 3 * y) % 5))   # pi: (x, y) -> (y, 2x + 3y)
            seen.add(src)
        self.assertEqual(seen, set(range(1, 25)))                 # every lane but (0, 0) moves once

    def test_permutation_of_zero_state(self):
        # First lane of Keccak-f[1600] applied to the all-zero state (Keccak team's
        # KeccakF-1600-IntermediateValues.txt: E7 DD E1 40 79 8F 25 F1 ...).
        out = k.keccak_p([0] * 25)
        self.assertEqual(out[0].to_bytes(8, "little").hex(), "e7dde140798f25f1")

    def test_permutation_is_a_bijection_on_samples(self):
        r = random.Random(7)
        states = [[r.getrandbits(64) for _ in range(25)] for _ in range(50)]
        self.assertEqual(len({tuple(k.keccak_p(s)) for s in states}), 50)
        self.assertEqual(k.keccak_p(states[0], 0), states[0])     # zero rounds is the identity

    def test_reduced_rounds_are_the_last_rounds(self):
        # 24 rounds = 12 rounds, then the last 12 rounds again.
        s = [i * 0x0123456789ABCDEF & (2**64 - 1) for i in range(25)]
        self.assertNotEqual(k.keccak_p(k.keccak_p(s, 12), 12), k.keccak_p(s, 24))
        save = k._RC
        try:                                                      # run only rounds 0..11
            k._RC = save[:12]
            first12 = k.keccak_p(s, 24)
        finally:
            k._RC = save
        self.assertEqual(k.keccak_p(first12, 12), k.keccak_p(s, 24))


class AgainstHashlib(unittest.TestCase):
    """Every message length from 0 to past two blocks, so every padding case is hit."""

    def test_sha3_all_lengths(self):
        r = random.Random(1)
        for name, fn, rate in (("sha3_224", k.sha3_224, 144), ("sha3_256", k.sha3_256, 136),
                               ("sha3_384", k.sha3_384, 104), ("sha3_512", k.sha3_512, 72)):
            for n in range(2 * rate + 3):
                m = r.randbytes(n)
                self.assertEqual(fn(m), getattr(hashlib, name)(m).digest(), f"{name} length {n}")

    def test_shake_all_lengths(self):
        r = random.Random(2)
        for name, fn, rate in (("shake_128", k.shake128, 168), ("shake_256", k.shake256, 136)):
            for n in range(2 * rate + 3):
                m = r.randbytes(n)
                self.assertEqual(fn(m, 2 * rate + 5), getattr(hashlib, name)(m).digest(2 * rate + 5), f"{name} length {n}")

    def test_long_message_and_long_output(self):
        m = random.Random(3).randbytes(50_000)
        self.assertEqual(k.sha3_256(m), hashlib.sha3_256(m).digest())
        self.assertEqual(k.shake256(m, 5000), hashlib.shake_256(m).digest(5000))

    def test_zero_length_output(self):
        self.assertEqual(k.shake128(b"abc", 0), b"")


class Streaming(unittest.TestCase):
    def test_absorb_in_pieces(self):
        r = random.Random(4)
        m = r.randbytes(1000)
        want = hashlib.shake_128(m).digest(64)
        for _ in range(25):
            cuts = sorted(r.sample(range(1001), 5))
            s = k.SHAKE128()
            last = 0
            for c in cuts + [1000]:
                s.absorb(m[last:c])
                last = c
            self.assertEqual(s.squeeze(64), want)

    def test_squeeze_in_pieces(self):
        # hashlib cannot do this: read the output stream a few bytes at a time.
        m = b"incremental squeeze"
        want = hashlib.shake_256(m).digest(1000)
        r = random.Random(5)
        for _ in range(25):
            s, got = k.SHAKE256().absorb(m), b""
            while len(got) < 1000:
                got += s.squeeze(min(r.choice([0, 1, 7, 135, 136, 137, 300]), 1000 - len(got)))
            self.assertEqual(got, want)

    def test_copy_forks_the_state(self):
        a = k.SHAKE128().absorb(b"prefix")
        b = a.copy()
        a.absorb(b"-one")
        b.absorb(b"-two")
        self.assertEqual(a.squeeze(32), hashlib.shake_128(b"prefix-one").digest(32))
        self.assertEqual(b.squeeze(32), hashlib.shake_128(b"prefix-two").digest(32))
        c = b.copy()                                              # copies of a squeezing sponge continue the stream
        self.assertEqual(b.squeeze(40), c.squeeze(40))

    def test_hashlib_style_aliases(self):
        self.assertEqual(k.SHAKE128().update(b"x").read(16), hashlib.shake_128(b"x").digest(16))


class Encodings(unittest.TestCase):
    def test_sp800_185_integer_encodings(self):
        self.assertEqual(k.left_encode(0), b"\x01\x00")           # SP 800-185 section 2.3.1
        self.assertEqual(k.right_encode(0), b"\x00\x01")
        self.assertEqual(k.left_encode(255), b"\x01\xff")
        self.assertEqual(k.left_encode(256), b"\x02\x01\x00")
        self.assertEqual(k.right_encode(65536), b"\x01\x00\x00\x03")

    def test_encode_string_and_bytepad(self):
        self.assertEqual(k.encode_string(b""), b"\x01\x00")
        self.assertEqual(k.encode_string(b"ab"), b"\x01\x10ab")   # length is in bits
        padded = k.bytepad(b"abc", 8)
        self.assertEqual(padded, b"\x01\x08abc\x00\x00\x00")
        self.assertEqual(len(k.bytepad(b"x" * 500, 168)) % 168, 0)

    def test_rfc9861_length_encode(self):
        self.assertEqual(k.length_encode(0), b"\x00")             # RFC 9861 section 3.3 examples
        self.assertEqual(k.length_encode(12), b"\x0c\x01")
        self.assertEqual(k.length_encode(65538), b"\x01\x00\x02\x03")


class NistSP800185Samples(unittest.TestCase):
    """All 40 sample cases NIST publishes for SP 800-185 (csrc.nist.gov example files)."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(HERE, "sp800_185_samples.json")) as f:
            cls.want = json.load(f)

    def test_all_forty_samples(self):
        d4, d200, key = bytes(range(4)), bytes(range(200)), bytes(range(0x40, 0x60))
        t1, t2, t3 = bytes([0, 1, 2]), bytes(range(0x10, 0x16)), bytes(range(0x20, 0x29))
        p24 = b"".join(bytes(range(b, b + 8)) for b in (0x00, 0x10, 0x20))
        p72 = b"".join(bytes(range(b, b + 12)) for b in (0x00, 0x10, 0x20, 0x30, 0x40, 0x50))
        es, mta, mtp, pd = b"Email Signature", b"My Tagged Application", b"My Tuple App", b"Parallel Data"
        got = {
            "cSHAKE #1": k.cshake128(d4, 32, custom=es), "cSHAKE #2": k.cshake128(d200, 32, custom=es),
            "cSHAKE #3": k.cshake256(d4, 64, custom=es), "cSHAKE #4": k.cshake256(d200, 64, custom=es),
        }
        for name, f128, f256 in (("KMAC", k.kmac128, k.kmac256), ("KMACXOF", k.kmacxof128, k.kmacxof256)):
            got[name + " #1"] = f128(key, d4, 32)
            got[name + " #2"] = f128(key, d4, 32, mta)
            got[name + " #3"] = f128(key, d200, 32, mta)
            got[name + " #4"] = f256(key, d4, 64, mta)
            got[name + " #5"] = f256(key, d200, 64)
            got[name + " #6"] = f256(key, d200, 64, mta)
        for name, f128, f256 in (("TupleHash", k.tuplehash128, k.tuplehash256),
                                 ("TupleHashXOF", k.tuplehashxof128, k.tuplehashxof256)):
            for i, (f, n) in enumerate(((f128, 32), (f256, 64))):
                got[f"{name} #{3 * i + 1}"] = f([t1, t2], n)
                got[f"{name} #{3 * i + 2}"] = f([t1, t2], n, mtp)
                got[f"{name} #{3 * i + 3}"] = f([t1, t2, t3], n, mtp)
        for name, f128, f256 in (("ParallelHash", k.parallelhash128, k.parallelhash256),
                                 ("ParallelHashXOF", k.parallelhashxof128, k.parallelhashxof256)):
            for i, (f, n) in enumerate(((f128, 32), (f256, 64))):
                got[f"{name} #{3 * i + 1}"] = f(p24, 8, n)
                got[f"{name} #{3 * i + 2}"] = f(p24, 8, n, pd)
                got[f"{name} #{3 * i + 3}"] = f(p72, 12, n, pd)
        self.assertEqual(len(self.want), 40)
        self.assertEqual(set(got), set(self.want))
        for name in sorted(got):
            self.assertEqual(got[name].hex(), self.want[name], name)

    def test_one_sample_spelled_out(self):
        # cSHAKE128 sample #1, readable without the JSON file.
        self.assertEqual(k.cshake128(bytes(range(4)), 32, custom=b"Email Signature").hex().upper(),
                         "C1C36925B6409A04F1B504FCBCA9D82B4017277CB5ED2B2065FC1D3814D5AAF5")


class Rfc9861Vectors(unittest.TestCase):
    """All 67 test vectors of RFC 9861 section 5 (TurboSHAKE128/256, KT128, KT256)."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(HERE, "rfc9861_vectors.json")) as f:
            cls.vectors = json.load(f)["vectors"]

    @staticmethod
    def _bytes(spec):
        return ptn(spec["ptn"]) if "ptn" in spec else bytes.fromhex(spec["hex"])

    def test_vector_file_is_complete(self):
        counts = {}
        for v in self.vectors:
            counts[v["fn"]] = counts.get(v["fn"], 0) + 1
        self.assertEqual(counts, {"TurboSHAKE128": 16, "TurboSHAKE256": 15, "KT128": 18, "KT256": 18})

    def test_vectors(self):
        ran = 0
        for v in self.vectors:
            if v["m"].get("ptn", 0) > 2_000_000 and not FULL:
                continue                                          # the 17**6-byte inputs: KECCAK_KIT_FULL=1
            m = self._bytes(v["m"])
            if v["fn"].startswith("Turbo"):
                out = getattr(k, v["fn"].lower())(m, v["outlen"], v["d"])
            else:
                out = getattr(k, v["fn"].lower())(m, v["outlen"], self._bytes(v["c"]))
            if "last" in v:
                out = out[-v["last"]:]
            self.assertEqual(out.hex(), v["expected"], v["label"])
            ran += 1
        self.assertEqual(ran, 67 if FULL else 63)

    def test_one_vector_spelled_out(self):
        # KT128 of the empty message, readable without the JSON file.
        self.assertEqual(k.kt128(b"", 32).hex().upper(),
                         "1AC2D450FC3B4205D19DA7BFCA1B37513C0803577AC7167F06FE2CE1F0EF39E5")

    def test_kt_chunk_boundary(self):
        # 8192 bytes of message plus the 1-byte empty-customization length makes 8193: two chunks.
        one, two = k.kt128(ptn(8191), 32), k.kt128(ptn(8192), 32)
        self.assertNotEqual(one, two)
        self.assertEqual(one, k.turboshake128(ptn(8191) + b"\x00", 32, 0x07))  # single-node form


class Properties(unittest.TestCase):
    def test_domain_separation_between_functions(self):
        m = b"same input"
        outs = [k.sha3_256(m), k.keccak256(m), k.shake256(m, 32), k.cshake256(m, 32, custom=b"x"),
                k.kmac256(b"k" * 32, m, 32), k.turboshake256(m, 32), k.kt256(m, 32),
                k.tuplehash256([m], 32), k.parallelhash256(m, 64, 32)]
        self.assertEqual(len(set(outs)), len(outs))

    def test_cshake_without_name_or_custom_is_shake(self):
        self.assertEqual(k.cshake128(b"abc", 32), hashlib.shake_128(b"abc").digest(32))
        self.assertNotEqual(k.cshake128(b"abc", 32, custom=b" "), hashlib.shake_128(b"abc").digest(32))
        self.assertNotEqual(k.cshake128(b"abc", 32, name=b"N"), k.cshake128(b"abc", 32, custom=b"N"))

    def test_tuplehash_is_unambiguous(self):
        # Plain concatenation cannot tell these apart. TupleHash must.
        self.assertNotEqual(k.tuplehash128([b"ab", b"c"], 32), k.tuplehash128([b"a", b"bc"], 32))
        self.assertNotEqual(k.tuplehash128([b"abc"], 32), k.tuplehash128([b"abc", b""], 32))
        self.assertNotEqual(k.tuplehash128([], 32), k.tuplehash128([b""], 32))

    def test_xof_variants_are_prefix_consistent_and_fixed_variants_are_not(self):
        key, m = b"K" * 32, b"message"
        self.assertEqual(k.kmacxof128(key, m, 64)[:32], k.kmacxof128(key, m, 32))
        self.assertNotEqual(k.kmac128(key, m, 64)[:32], k.kmac128(key, m, 32))   # length is bound in
        self.assertEqual(k.tuplehashxof256([m], 80)[:20], k.tuplehashxof256([m], 20))
        self.assertNotEqual(k.tuplehash256([m], 80)[:20], k.tuplehash256([m], 20))
        self.assertEqual(k.parallelhashxof128(m, 3, 50)[:10], k.parallelhashxof128(m, 3, 10))
        self.assertNotEqual(k.parallelhash128(m, 3, 50)[:10], k.parallelhash128(m, 3, 10))

    def test_kmac_depends_on_key_custom_and_message(self):
        base = k.kmac256(b"A" * 32, b"msg", 32, b"app")
        self.assertNotEqual(base, k.kmac256(b"B" * 32, b"msg", 32, b"app"))
        self.assertNotEqual(base, k.kmac256(b"A" * 32, b"msh", 32, b"app"))
        self.assertNotEqual(base, k.kmac256(b"A" * 32, b"msg", 32, b"apq"))

    def test_parallelhash_block_size_matters_and_empty_input_works(self):
        m = bytes(range(100))
        self.assertNotEqual(k.parallelhash128(m, 10, 32), k.parallelhash128(m, 20, 32))
        self.assertEqual(len(k.parallelhash256(b"", 8, 64)), 64)
        self.assertEqual(k.parallelhash128(m, 100, 32), k.parallelhash128(m, 100, 32))

    def test_turboshake_domain_byte_separates(self):
        outs = {k.turboshake128(b"m", 32, d) for d in range(1, 0x80)}
        self.assertEqual(len(outs), 0x7F)

    def test_kt_customization_separates(self):
        self.assertNotEqual(k.kt128(b"m", 32), k.kt128(b"m", 32, b"c"))
        self.assertNotEqual(k.kt128(b"mc", 32), k.kt128(b"m", 32, b"c"))     # no splicing across the boundary

    def test_single_bit_flip_changes_about_half_the_output(self):
        m = bytearray(200)
        a = k.sha3_512(bytes(m))
        m[77] ^= 0x10
        b = k.sha3_512(bytes(m))
        diff = bin(int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).count("1")
        self.assertTrue(180 < diff < 332, diff)                   # 512 bits, expect about 256


class Errors(unittest.TestCase):
    def test_bad_sponge_parameters(self):
        for rate, suffix in ((0, 0x06), (200, 0x06), (135, 0x06), (136, 0x00), (136, 0x80), (136, 0xFF)):
            with self.assertRaises(ValueError):
                k.Sponge(rate, suffix)

    def test_turboshake_domain_range(self):
        for d in (0x00, 0x80, 0xFF, -1):
            with self.assertRaises(ValueError):
                k.turboshake128(b"", 32, d)

    def test_negative_output_length(self):
        with self.assertRaises(ValueError):
            k.shake128(b"", -1)

    def test_absorb_after_squeeze(self):
        s = k.SHAKE128().absorb(b"a")
        s.squeeze(1)
        with self.assertRaises(RuntimeError):
            s.absorb(b"b")

    def test_parallelhash_block_size(self):
        for b in (0, -8):
            with self.assertRaises(ValueError):
                k.parallelhash128(b"data", b, 32)

    def test_tuplehash_rejects_a_bare_string(self):
        for bad in (b"abc", bytearray(b"abc"), "abc"):
            with self.assertRaises(TypeError):
                k.tuplehash128(bad, 32)

    def test_keccak_p_arguments(self):
        with self.assertRaises(ValueError):
            k.keccak_p([0] * 24)
        for rounds in (-1, 25):
            with self.assertRaises(ValueError):
                k.keccak_p([0] * 25, rounds)

    def test_input_is_not_modified(self):
        state = [3] * 25
        k.keccak_p(state)
        self.assertEqual(state, [3] * 25)
        data = bytearray(b"abc")
        k.sha3_256(data)
        self.assertEqual(data, bytearray(b"abc"))


class CommandLine(unittest.TestCase):
    def run_cli(self, *args, stdin=None):
        return subprocess.run([sys.executable, os.path.join(ROOT, "keccak_kit.py"), *args],
                              input=stdin, capture_output=True)

    def test_file_and_stdin(self):
        data = b"hello keccak\n"
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(data)
        try:
            r = self.run_cli("sha3-256", f.name)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.decode().split()[0], hashlib.sha3_256(data).hexdigest())
        finally:
            os.unlink(f.name)
        r = self.run_cli("shake128", "-n", "50", stdin=data)
        self.assertEqual(r.stdout.decode().split(), [hashlib.shake_128(data).hexdigest(50), "-"])

    def test_keyed_and_customized(self):
        r = self.run_cli("kmac256", "--key", "40" * 32, "--custom", "app", "-n", "16", stdin=b"m")
        self.assertEqual(r.stdout.decode().split()[0], k.kmac256(b"\x40" * 32, b"m", 16, b"app").hex())
        r = self.run_cli("kt128", "--custom", "ctx", stdin=b"m")
        self.assertEqual(r.stdout.decode().split()[0], k.kt128(b"m", 32, b"ctx").hex())

    def test_usage_errors_exit_2(self):
        for args in (["kmac128"], ["sha3-256", "--key", "00"], ["sha3-256", "-n", "8"],
                     ["shake128", "--custom", "x"], ["kmac128", "--key", "zz"], ["md5"], ["shake128", "-n", "-1"]):
            r = self.run_cli(*args, stdin=b"")
            self.assertEqual(r.returncode, 2, args)


if __name__ == "__main__":
    unittest.main()
