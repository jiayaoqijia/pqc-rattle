# Test vectors

Each file is a list of records, separated by blank lines. A line is
`key = value`, or a comment after `#`. The scripts in `tools/` made them, and
[THIRD_PARTY.md](../THIRD_PARTY.md) has their licences.

This is where each file comes from, and what it does not show.

- **Hash kernels**: generated with Python's `hashlib` and `hmac` by
  `tools/gen_hash_vectors.py`.
- **ML-KEM**: every case of the NIST ACVP `ML-KEM-keyGen-FIPS203` and
  `ML-KEM-encapDecap-FIPS203` files, including the key checks and the
  decapsulation cases with modified ciphertexts. `mlkem_wycheproof.txt` has
  one case of each kind from Wycheproof.
- **ML-DSA**: every NIST ACVP key generation case, and the first few cases
  of each signature generation and verification group (deterministic and
  hedged; internal, external-mu, pure and pre-hash; valid and invalid
  signatures). Pre-hash is implemented for SHA-256, SHA-512, SHA3-256,
  SHA3-512, SHAKE128 and SHAKE256 only; ACVP cases with other hash
  functions are skipped. `mldsa_wycheproof.txt` has one case of each kind
  from Wycheproof, such as badly encoded hints and secret keys out of range.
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
- **XMSS^MT**: one signature for each of the 56 sets in `xmssmt.txt`, made
  with the XMSS reference implementation by `tools/xmssmt_reference.c`. All
  have to verify. For the 21 sets whose subtrees have height 5, the key pair
  and the signature also have to match byte for byte. Those of height 10
  matched once too, but take too long for the tests. Our key generation and
  signing were never run for subtrees of height 20.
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

Some checks were made once, on 2026-12-19, and are not in the tests:

- All 547 ML-DSA and 1,021 SLH-DSA cases of NIST's ACVP files (commit
  c719d09) passed. Another 295 use pre-hash functions that we don't have.
- All 2,863 Wycheproof cases for ML-KEM and ML-DSA (commit cb2308f) that were
  tried gave the right result. Those on HPKE were not tried.
- All 400 ML-DSA vectors of Ethereum's EIP-8051 gave the same keys and
  signatures.
- LMS and HSS gave the same public keys and signatures, byte for byte, as
  Cisco's hash-sigs (commit 7768828), with SHA-256 and n = 32, for 37
  choices of 1 to 8 levels and trees of height 5 and 10. Each verified the
  other's signatures, and both refused the same damaged ones.
- ML-KEM, ML-DSA and SLH-DSA agreed with OpenSSL 4.1.1 in 150,462 comparisons
  on random and damaged input.
