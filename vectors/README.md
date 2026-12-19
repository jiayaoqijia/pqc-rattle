# Test vectors

Each file is a list of records, separated by blank lines. A line is
`key = value`, or a comment after `#`. The scripts in `tools/` made them, and
[THIRD_PARTY.md](../THIRD_PARTY.md) has their licences.

This is where each file comes from, and what it does not show.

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
