# keccak-kit

The whole Keccak family from one permutation, in one file of pure Python. Standard library only. Python 3.10 or newer.

Python's `hashlib` gives you SHA-3 and SHAKE and stops there. This gives you everything NIST and the IETF built on the same sponge, checked against every published test case:

| Standard | Functions | Proof |
|---|---|---|
| FIPS 202 | SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128, SHAKE256 | 1,538 messages compared with `hashlib`, covering every length from 0 to past two blocks |
| SP 800-185 | cSHAKE, KMAC, KMACXOF, TupleHash, TupleHashXOF, ParallelHash, ParallelHashXOF (128 and 256) | 40 of 40 NIST sample cases |
| RFC 9861 | TurboSHAKE128, TurboSHAKE256, KangarooTwelve (KT128 and KT256) | 67 of 67 RFC test vectors |
| Legacy | Keccak-256 with the pre-standard padding (the Ethereum hash) | known answers |

These are the hashes under the post-quantum standards: ML-KEM (FIPS 203) uses SHA3-256, SHA3-512, SHAKE128 and SHAKE256; ML-DSA (FIPS 204) uses SHAKE128 and SHAKE256; SLH-DSA (FIPS 205) has a SHAKE256 family. If you want to read how they work, the core is about 30 lines: `keccak_p`.

## Use

```python
import keccak_kit as k

k.sha3_256(b"abc")                       # same bytes as hashlib.sha3_256(b"abc").digest()
k.shake128(b"abc", 64)                   # 64 bytes of output

# A real XOF: read the output stream a piece at a time (hashlib cannot do this)
x = k.SHAKE128().absorb(b"seed")
x.squeeze(8).hex()                       # '2562934758924276'
x.squeeze(8).hex()                       # '1d31f826ba4b757b', the NEXT 8 bytes

# KMAC: a keyed MAC with no HMAC construction needed
k.kmac256(b"k" * 32, b"payload", 32, custom=b"my-app v1")

# TupleHash: hash a list so that ("alice", "bob") and ("alic", "ebob") differ
k.tuplehash128([b"alice", b"bob"], 32)

# KangarooTwelve: 12 rounds instead of 24, tree hashing for long inputs
k.kt128(b"hello", 32, custom=b"")
```

All lengths are in bytes. Every function returns `bytes`.

| Call | Notes |
|---|---|
| `sha3_224/256/384/512(data)` | fixed-length digests |
| `shake128/256(data, n)`, `SHAKE128()`, `SHAKE256()` | one-shot, or a sponge with `absorb` and `squeeze` |
| `cshake128/256(data, n, name=b"", custom=b"")`, `cSHAKE128/256(name, custom)` | with both strings empty this is plain SHAKE, as SP 800-185 requires |
| `kmac128/256(key, data, n, custom=b"")`, `kmacxof128/256(...)` | MAC, and the arbitrary-length variant |
| `tuplehash128/256(items, n, custom=b"")`, `tuplehashxof128/256(...)` | `items` is a list of byte strings |
| `parallelhash128/256(data, block, n, custom=b"")`, `parallelhashxof128/256(...)` | `block` is the block size in bytes |
| `turboshake128/256(data, n, domain=0x1F)`, `TurboSHAKE128/256(domain)` | `domain` is the byte D, 0x01 to 0x7F |
| `kt128(data, n, custom=b"")`, `kt256(...)` | KangarooTwelve |
| `keccak256(data)` | Ethereum's hash. Not SHA3-256 |
| `Sponge(rate, suffix, rounds=24)`, `keccak_p(lanes, rounds=24)` | the building blocks |

From the shell:

```
$ echo hello | python3 keccak_kit.py sha3-256
b314e28493eae9dab57ac4f0c6d887bddbbeb810e900d818395ace558e96516d  -
$ echo hello | python3 keccak_kit.py kt128 --custom demo -n 16
9a8c92d1c870865234f0551cd6969220  -
$ python3 keccak_kit.py kmac256 --key 404142...5f --custom "my app" firmware.bin
```

Algorithms: `sha3-224`, `sha3-256`, `sha3-384`, `sha3-512`, `keccak-256`, `shake128`, `shake256`, `cshake128`, `cshake256`, `kmac128`, `kmac256`, `turboshake128`, `turboshake256`, `kt128`, `kt256`. Run `python3 keccak_kit.py -h` for the options.

## Tests

```
python3 -m unittest discover -s tests -v
```

42 tests, about 6 seconds, offline. What they check:

- **Tables.** The module derives its round constants and rotation offsets from the FIPS 202 formulas. The tests compare them with the offset table in FIPS 202 (Table 2) and the 24 round constants published by the Keccak team.
- **FIPS 202.** Every message length from 0 through two full blocks plus two bytes, for all six functions, against `hashlib`. That hits every padding case, including the one where the suffix and the final padding bit share a byte.
- **SP 800-185.** All 40 sample cases from NIST's example files (`tests/sp800_185_samples.json`). Each expected output was compared in full with the NIST files.
- **RFC 9861.** All 67 vectors from section 5 (`tests/rfc9861_vectors.json`), including the tree-hashing edge cases at 8,191, 8,192 and 16,385 bytes. The default run does 63. The other four hash 24 MB each:

  ```
  KECCAK_KIT_FULL=1 python3 -m unittest discover -s tests     # all 67, about 70 seconds
  ```
- **Streaming.** Absorbing in random pieces and squeezing in random pieces give the same bytes as one call.
- **Properties.** TupleHash tells `("ab", "c")` from `("a", "bc")`. XOF variants are prefix-consistent and fixed-length variants are not. All 127 TurboSHAKE domain bytes give different outputs.
- **Errors.** Bad rates, bad domain bytes, negative lengths, absorbing after squeezing, a bare string passed to TupleHash: each raises.
- **Command line.** Output matches `hashlib`; usage errors exit 2.

During development the code was also compared with PyCryptodome 4.7.0 on 800 random inputs (cSHAKE, KMAC, TupleHash, TurboSHAKE, KT128, Keccak-256) with zero differences, and five bugs were planted on purpose (a wrong rotation offset, a wrong padding bit, a swapped length encoding, a short tree marker, a wrong ParallelHash chaining length). Each one turned the suite red.

## Map to the standards

| Standard text | Here |
|---|---|
| FIPS 202 section 3.2, the five step mappings | `keccak_p` (theta, rho, pi, chi, iota in order) |
| FIPS 202 Algorithm 5, round constants | `_build_tables` |
| FIPS 202 section 4, the sponge, and section 5.1, pad10*1 | `Sponge` |
| FIPS 202 section 6, SHA-3 and SHAKE (suffixes 01 and 1111) | `sha3_*`, `shake*` (suffix bytes 0x06 and 0x1F) |
| SP 800-185 section 2.3, encodings | `left_encode`, `right_encode`, `encode_string`, `bytepad` |
| SP 800-185 sections 3 to 6 | `cshake*`, `kmac*`, `tuplehash*`, `parallelhash*` |
| RFC 9861 section 2, TurboSHAKE | `turboshake*` (Keccak-p[1600, 12]) |
| RFC 9861 section 3, KangarooTwelve | `kt128`, `kt256`, `length_encode` |

## Honest limits

- **For learning and testing, not for protecting data.** Python integer arithmetic is not constant-time, so KMAC here can leak key material through timing. Nobody has audited this code. For real use pick `hashlib`, OpenSSL, or a vetted library.
- **Slow.** About 0.7 MB/s for SHA3-256 and 1.6 MB/s for KT128 on the build machine. C implementations are hundreds of times faster.
- **Whole bytes only.** FIPS 202 allows messages of any bit length. This code takes and returns bytes.
- **No minimum lengths enforced.** SP 800-185 section 8.4 sets minimum key and tag lengths for KMAC in real use. `kmac128` and `kmac256` accept any length so the sample cases can run.
- **ParallelHash and KangarooTwelve run their blocks one after another.** The output is the standard's; the speed-up from hashing blocks at the same time is not here. Both take the whole input in memory.
- **cSHAKE's `name` argument is reserved by NIST** for functions it defines (KMAC, TupleHash, ParallelHash). Use `custom` for your own domain separation.
- Keys and messages stay in ordinary Python memory and are never wiped.

## References

- [FIPS 202](https://doi.org/10.6028/NIST.FIPS.202), SHA-3 Standard
- [SP 800-185](https://doi.org/10.6028/NIST.SP.800-185), SHA-3 Derived Functions, and NIST's [example values](https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values)
- [RFC 9861](https://www.rfc-editor.org/rfc/rfc9861), KangarooTwelve and TurboSHAKE

## License

MIT. See LICENSE.

## Support

If this project saved you time, you can support its development on Ko-fi: https://ko-fi.com/shirebound
