# Test vectors

Each file is a list of records, separated by blank lines. A line is
`key = value`, or a comment after `#`. The scripts in `tools/` made them, and
[THIRD_PARTY.md](../THIRD_PARTY.md) has their licences.

This is where each file comes from, and what it does not show.

## Building blocks

- **SHA-2 and SHA-3**: generated with Python's `hashlib` and `hmac` by
  `tools/gen_hash_vectors.py`. Keccak-256, which Python doesn't have, is tested
  only through the schemes that use it.
- **BLAKE2**: all 1,024 official cases for BLAKE2b and BLAKE2s, and 218 from
  Python's `hashlib` for salts, personalizations and short outputs.
- **BLAKE3**: the official vectors, in all three modes. They are in `wotsc.txt`.

## Key exchange

- **ML-KEM**: every case of the NIST ACVP `ML-KEM-keyGen-FIPS203` and
  `ML-KEM-encapDecap-FIPS203` files, including the key checks and the
  decapsulation cases with modified ciphertexts. `mlkem_wycheproof.txt` has
  one case of each kind from Wycheproof.
- **Kyber**: the first 10 cases for each set of the known-answer files in the
  round 3 package that NIST published.
- **X25519**: the test vectors of RFC 7748, copied by hand, and all 518
  Wycheproof cases.
- **Hybrids**: key exchanges that OpenSSL 4.1.1 made, for X25519MLKEM768.
  For X25519MLKEM1024, two handshakes that Zcash's Zakura recorded, with an
  independent implementation. For the two of SSH, exchanges with the server of
  OpenSSH 10.6p1, whose signature covers the secret. For X-Wing, the three
  vectors of its draft.
- **FrodoKEM, NTRU, NTRU Prime, HQC**: the first cases of each official
  known-answer file, unchanged: 1 per set for FrodoKEM (from
  microsoft/PQCrypto-LWEKE), 10 for NTRU, and 5 for NTRU Prime and HQC
  (from Bouncy Castle's test data). Keys, ciphertexts and shared secrets
  have to match byte for byte, and damaged ciphertexts must give another
  secret. The complete files have 100 cases per set, and all of them
  passed once under rustc: 9600 checks for FrodoKEM, 4200 for NTRU, 8400
  for NTRU Prime and 3600 for HQC. They are too large to keep here.
  `tools/nist_kat.py` converts them.
- **sntrup4591761**: 16 of the 128 cases that the authors of Decred's Go
  package made with the Sage code of the paper.

## Signatures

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
  an independent implementation. The tests only verify with trees of height
  20 and 25, and never make them.
- **XMSS**: Botan's XMSS test vectors, which Botan generated with the XMSS
  reference implementation: verification for all 21 sets, invalid
  signatures for the 12 RFC 8391 sets, and key generation and signing for
  the seven sets of height 10.
- **XMSS^MT**: one signature for each of the 56 sets in `xmssmt.txt`, made
  with the XMSS reference implementation by `tools/xmssmt_reference.c`. All
  have to verify. For the 21 sets whose subtrees have height 5, the key pair
  and the signature also have to match byte for byte. The taller ones take too
  long for the tests, and matched once; see below.
- **Falcon**: all 100 cases of each of the two NIST known-answer files of
  the round 3 submission (as kept in Bouncy Castle's test data). Key pairs
  and signatures have to match byte for byte, and damaged copies must be
  refused. FIPS 206 (FN-DSA) was not final when this was written, so this
  is Falcon as submitted, not FN-DSA.
- **UOV**: the first 10 cases per set of the reference implementation's
  known-answer files, with digests in place of the keys, which are too large.
  They match the checksums that its repository publishes.

## Signatures from blockchains

- **leanSPHINCS and leanXMSS**: made by `tools/lean.py` with the two Python
  references of the Ethereum Foundation.
- **SHRINCS**: made by `tools/shrincs.py` with the Python reference of BIP 363.
  That publishes its 12 cases only as fingerprints, so the script makes them
  again and compares. The other cases have leaves at every kind of depth, and
  signatures where just one rule is broken. Balanced trees deeper than 10 were
  never built here. The vectors of `libshrincs` are of no use, since they follow
  an older draft.
- **Bonsai**: all 36 cases of the reference implementation's own file, 25 of
  which must be refused.
- **SLH-DSA with BLAKE2s**: the test data of starknet.js, with more signatures
  and verdicts from its code. We did not run the contracts that verify them on
  Starknet.
- **Raccoon-G-44**: made by `tools/raccoong_reference.c` with libdogecoin. Three
  cases are its own test data, which come from the Python code that it ports.
- **Winternitz**: the six signatures in the test data of solana-winternitz, with
  its default hash and encoding.
- **WOTS+C**: the test data of Kaspa's pull request, and more cases from its
  code. It has no format for secret keys, so that is ours.
- **Lamport**: one case is the conformance vector of the format's description.
  The other three come from a small Python model in `tools/lamport.py`, which we
  wrote from the same description, so they are not independent.

## Checked once

Some checks were made once, on 2026-12-19, and are not in the tests:

- All 547 ML-DSA and 1,021 SLH-DSA cases of NIST's ACVP files (commit
  c719d09) passed. Another 295 use pre-hash functions that we don't have.
  The same ML-DSA cases passed again after its signing code lost two branches
  on secret values. 120,000 signatures were the same before and after.
- The branches and addresses that depend on secrets, with Valgrind 3.22 on
  x86-64. The README's [section on timing](../README.md#timing) has the result.
  Of the programs that Rattle built, we ran one or two parameter sets of each
  scheme: key generation, decapsulation or signing, and mostly encapsulation.
  Falcon's key generation and the hybrids other than X-Wing were left out. For
  `cargo`, each scheme ran once with `-O3`.
- All 2,863 Wycheproof cases for ML-KEM and ML-DSA (commit cb2308f) that were
  tried gave the right result. Those on HPKE were not tried.
- All 400 ML-DSA vectors of Ethereum's EIP-8051 gave the same keys and
  signatures.
- LMS and HSS gave the same public keys and signatures, byte for byte, as
  Cisco's hash-sigs (commit 7768828), with SHA-256 and n = 32. That was for 43
  choices of 1 to 8 levels: single trees of height 5, 10 and 15 with every
  Winternitz parameter, two of height 20 (W1 and W4), and others with several
  levels. Each verified the other's signatures, and both refused the same
  damaged ones: 9,460 comparisons.
- XMSS and XMSS^MT gave the same key pair and the same signature as the
  reference implementation for all 21 and all 56 sets. For the 21 sets with
  trees of height 20, both ran with a change that computes the leaves on many
  cores. One of those was also run without it, which took our code 73 minutes.
- All 300 cases of the Kyber package, all 128 of sntrup4591761, and all 100 per
  set of UOV passed.
- leanSPHINCS and leanXMSS accepted 9 signatures that leanVM made, and refused
  damaged copies of them.
- SHRINCS gave the same 1,080 signatures as its reference for 240 random keys,
  and the same verdict on 63,120 other ones. WOTS+C did so for 3,000 keys and
  87,000 verdicts.
- The BLAKE2s sets of SLH-DSA gave the same 360 signatures as starknet.js, and
  both refused 14,400 bad inputs.
- UOV gave the same 3,400 keys and signatures as its reference, and the same
  40,800 verdicts. Raccoon-G gave the same 600 keys, 2,400 child keys and
  2,400 signatures, and the same 40,800 verdicts.
- BLAKE2 agreed with `hashlib` on 200,000 random inputs, and BLAKE3 with its
  reference on 10,803.
- ML-KEM, ML-DSA and SLH-DSA agreed with OpenSSL 4.1.1 in 150,462 comparisons
  on random and damaged input.
