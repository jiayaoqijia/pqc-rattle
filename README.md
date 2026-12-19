# pqc-rattle

Post-quantum algorithms written for [Rattle](https://github.com/anthropics/rattle),
a Rust-like language whose programs are checked by the AnTT proof assistant.

Everything here is currently in Rattle's Rust dialect (`.rs` files): plain
loops, fixed-size arrays and `Vec<u8>`, no iterators, traits, generics or
unsafe code. The same sources therefore also build with stable `rustc`,
which is how they were first tested.

This is an experiment with a research-preview language. Do not use it to
protect anything.

## What is here

| Crate | Contents | Specification |
|---|---|---|
| `crates/sha3` | Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, SHAKE256 | FIPS 202 |
| `crates/sha2` | SHA-256, SHA-512, HMAC, MGF1 | FIPS 180-4, FIPS 198-1 |
| `crates/mlkem` | ML-KEM-512/768/1024: key generation, encapsulation, decapsulation, key checks | FIPS 203 |
| `crates/mldsa` | ML-DSA-44/65/87: key generation, signing, verification; pure, pre-hash and external-mu | FIPS 204 |
| `crates/slhdsa` | SLH-DSA, all 12 parameter sets: key generation, signing, verification; pure and pre-hash | FIPS 205 |
| `crates/lms` | LMS and HSS: verification, key generation, signing | RFC 8554, RFC 9858, SP 800-208 |
| `crates/xmss` | XMSS and XMSS^MT: verification, key generation, signing | RFC 8391, SP 800-208 |
| `crates/falcon` | Falcon-512/1024: key generation, signing, verification | Falcon specification, round 3 |
| `crates/frodo` | FrodoKEM and eFrodoKEM 640/976/1344, with AES or SHAKE: key generation, encapsulation, decapsulation | FrodoKEM as submitted to ISO, and round 3 |
| `crates/ntru` | NTRU-HPS and NTRU-HRSS, six sets: key generation, encapsulation, decapsulation | NTRU specification, round 3 |
| `crates/ntruprime` | Streamlined NTRU Prime and NTRU LPRime, six sizes each: key generation, encapsulation, decapsulation | NTRU Prime specification, round 3 |
| `crates/hqc` | HQC-1/3/5: key generation, encapsulation, decapsulation | HQC reference implementation of 2026-10-12 |
| `crates/aes` | AES-128/256 block encryption, bitsliced | FIPS 197 |
| `crates/sort` | Sorting with a fixed pattern of comparisons | |
| `crates/nistrng` | The generator behind NIST's known-answer files, used by the tests only | SP 800-90A |
| `crates/katfile` | Reader for the vector files, used by the tests only | |
| `tests/*` | One known-answer test binary per scheme | |
| `vectors/*` | The known-answer files | |
| `tools/*` | The scripts that made the vector files | |

All randomness comes from the caller: key generation takes its seeds, and
signing and encapsulation take their random input, as arguments. These are
the "internal" or derandomized functions of the standards.

## Status

Each cell says what was actually run. "rustc" is stable rustc 1.100 on
macOS arm64 and nightly 2026-08-15 on x86-64 Linux, in release mode with
overflow checks on. Both gave the same results. "Rattle" is the executable
of a proved Bazel build with `o3 = True`, made with Rattle's own compiler
(commit 3237c1496) on x86-64 Linux.

| Scheme | Parameter sets | Ported | Vectors pass under rustc | Vectors pass under Rattle | Proved build | Contracts proved |
|---|---|---|---|---|---|---|
| Hash kernels | SHA3-256/512, SHAKE128/256, SHA-256/512, HMAC | yes | yes, 872 checks | yes, 872 checks | yes | none written |
| ML-KEM | 512, 768, 1024 | yes | yes, 390 checks | yes, 390 checks | yes | none written |
| ML-DSA | 44, 65, 87 | yes | yes, 339 checks | yes, 339 checks | yes | none written |
| SLH-DSA | SHA2 and SHAKE, 128s/128f/192s/192f/256s/256f | yes | yes, 108 checks | yes, 108 checks | yes | none written |
| LMS / HSS | SHA-256 and SHAKE256, n = 32 and 24, W1/2/4/8, H5 to H25 | yes | yes, 499 checks (see limits) | yes, 499 checks | yes | none written |
| XMSS | all 21 sets of RFC 8391 and SP 800-208 | yes | yes, 224 checks (see limits) | yes, 224 checks | yes | none written |
| XMSS^MT | all 56 sets of RFC 8391 and SP 800-208 | yes | self-consistency only, 150 checks (see limits) | self-consistency only, 150 checks | yes | none written |
| Falcon | 512, 1024 | yes | yes, 2800 checks | yes, 2800 checks | yes | none written |
| FrodoKEM, eFrodoKEM | 640, 976, 1344, each with AES and SHAKE | yes | yes, 96 checks | yes, 96 checks | yes | none written |
| NTRU | hps2048509, hps2048677, hps4096821, hps40961229, hrss701, hrss1373 | yes | yes, 420 checks | yes, 420 checks | yes | none written |
| NTRU Prime | sntrup and ntrulpr 653, 761, 857, 953, 1013, 1277 | yes | yes, 420 checks | yes, 420 checks | yes | none written |
| HQC | 1, 3, 5 | yes | yes, 180 checks | yes, 180 checks | yes | none written |

"Proved build" means that Rattle checked a proof that the test program, with
every crate below it, has no undefined behavior. No code here is `unsafe`,
and no module is left out of the proof. It does not mean that the answers
are right, or that the code never panics or always ends. Nobody has written
contracts for that yet, so the vectors are the only evidence of it.

Under rustc, every scheme was also called with damaged and random keys,
ciphertexts and signatures, about 320,000 calls in all. This found one
panic, in Falcon signing with a malformed secret key, which is now refused.
The other functions returned without a panic. The program that did this is
not in the repository.

### Where the vectors come from, and their limits

- **Hash kernels**: generated with Python's `hashlib` and `hmac` by
  `tools/gen_hash_vectors.py`.
- **ML-KEM**: every case of the NIST ACVP `ML-KEM-keyGen-FIPS203` and
  `ML-KEM-encapDecap-FIPS203` files, including the key checks and the
  decapsulation cases with modified ciphertexts.
- **ML-DSA**: every NIST ACVP key generation case, and the first few cases
  of each signature generation and verification group (deterministic and
  hedged; internal, external-mu, pure and pre-hash; valid and invalid
  signatures). Pre-hash is implemented for SHA-256, SHA-512, SHA3-256,
  SHA3-512, SHAKE128 and SHAKE256 only; ACVP cases with other hash
  functions are skipped.
- **SLH-DSA**: a subset of the NIST ACVP files, the same for each of the
  12 sets: 2 key generation, 2 signing (one deterministic, one with added
  randomness) and 3 verification cases (2 valid, 1 invalid). The full ACVP
  files are 67 MB. Pre-hash has the same six hash functions as ML-DSA.
- **LMS / HSS**: the NIST ACVP LMS files (which only cover SHA-256/192 at
  H5 and H10), the test cases of RFC 8554 Appendix F and RFC 9858
  Appendix A, and damaged copies of good signatures that must be refused.
  ACVP's signature generation cases carry no seed, so they are used as
  verification cases. Signing is checked byte for byte against the RFC
  cases that publish a seed, and beyond those only against a small Python
  model in `tools/acvp_lms.py` written for this repository, which is not
  an independent implementation. Trees of height 20 and 25 are only
  verified, never generated, in the tests.
- **XMSS**: Botan's XMSS test vectors, which Botan generated with the XMSS
  reference implementation: verification for all 21 sets, invalid
  signatures for the 12 RFC 8391 sets, and key generation and signing for
  the seven sets of height 10.
- **XMSS^MT**: no outside vectors were found, and the reference
  implementation was not run. The tests sign and verify with ten sets
  whose subtrees have height 5 and check that damaged signatures are
  refused. XMSS^MT shares all of its code with XMSS, but its signatures
  have not been compared with another implementation.
- **Falcon**: all 100 cases of each of the two NIST known-answer files of
  the round 3 submission (as kept in Bouncy Castle's test data). Key pairs
  and signatures have to match byte for byte, and damaged copies must be
  refused. FIPS 206 (FN-DSA) was not final when this was written, so this
  is Falcon as submitted, not FN-DSA.
- **FrodoKEM, NTRU, NTRU Prime, HQC**: the first cases of each official
  known-answer file, unchanged: 1 per set for FrodoKEM (from
  microsoft/PQCrypto-LWEKE), 10 for NTRU, and 5 for NTRU Prime and HQC
  (from Bouncy Castle's test data). Keys, ciphertexts and shared secrets
  have to match byte for byte, and damaged ciphertexts must give another
  secret. The complete files have 100 cases per set, and all of them
  passed once under rustc: 9600 checks for FrodoKEM, 4200 for NTRU, 8400
  for NTRU Prime and 3600 for HQC. They are too large to keep here.
  `tools/nist_kat.py` converts them.

## Running the tests with rustc

```sh
cargo run --release -p hashes -- vectors/hashes.txt
cargo run --release -p mlkem-kat -- vectors/mlkem.txt
cargo run --release -p mldsa-kat -- vectors/mldsa.txt
cargo run --release -p slhdsa-kat -- vectors/slhdsa.txt
cargo run --release -p lms-kat -- vectors/lms.txt
cargo run --release -p xmss-kat -- vectors/xmss.txt
cargo run --release -p falcon-kat -- vectors/falcon.txt
cargo run --release -p frodo-kat -- vectors/frodo.txt
cargo run --release -p ntru-kat -- vectors/ntru.txt
cargo run --release -p ntruprime-kat -- vectors/ntruprime.txt
cargo run --release -p hqc-kat -- vectors/hqc.txt
```

Each prints `<name>: N passed, 0 failed` and exits with 1 on any failure.

## Building with Rattle

Rattle needs x86-64 Linux. `MODULE.bazel` finds the Rattle checkout by
path, so edit the path there first. Then, for example:

```sh
bazel build //tests/mlkem:mlkem_kat
bazel-bin/tests/mlkem/mlkem_kat vectors/mlkem.txt
```

A Bazel build also proves the crate. In the Rust dialect that verdict is
about memory safety only: a program may still panic or return a wrong
answer. The first build also checks the proofs of Rattle's standard library,
so `bazel build //tests/...` took 16 minutes on 8 cores.

## Security notes

- **Timing is not verified.** Rattle gives no constant-time guarantee and
  has no intrinsics. The lattice code avoids secret-dependent branches,
  divisions and table lookups where the algorithms call for it (Barrett
  and special-form reductions, masked selects, a masked comparison in
  decapsulation), but nothing checks what the compiler emits.
- **Known variable time**: Falcon key generation, whose integers have a
  length that depends on the key, and the sampling of HQC's secret
  vectors, whose rejections its format fixes.
- **No secret is wiped** from memory after use.
- **LMS, HSS, XMSS and XMSS^MT are stateful.** Signing twice with the same
  index breaks them. The signing functions take the index or state and
  return the next one; storing it safely is the caller's job.
- **Inputs to signing and decapsulation are trusted** to be well-formed
  keys of the right length; verification and encapsulation check theirs. Falcon
  signing also refuses a key whose four polynomials do not belong together.

## Sources and licences

The code was written from the standards and specifications. Where it
follows a reference implementation the file says so:

- `crates/falcon/src/{fpr,sign,keygen}.rs` follow the Falcon reference
  implementation by Thomas Pornin, whose licence (MIT) is in
  `crates/falcon/LICENSE-falcon`.
- HQC follows its reference implementation (public domain), as carried by
  liboqs.
- NTRU follows its reference implementation (CC0), and NTRU Prime the
  structure of its own (public domain).
- FrodoKEM keeps the formats of microsoft/PQCrypto-LWEKE (MIT).
- The branch-free `Decompose` of ML-DSA follows the pq-crystals Dilithium
  reference (public domain / CC0).
- The one-pass tree hashing of SLH-DSA follows the SPHINCS+ reference
  (CC0).
- XMSS follows the key formats of the xmss-reference implementation (CC0).

The vector files derive from NIST's ACVP-Server, the RFC texts, Botan's and
Bouncy Castle's test data, and microsoft/PQCrypto-LWEKE.
