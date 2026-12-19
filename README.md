# pqc-rattle

Post-quantum cryptography in [Rattle](https://github.com/anthropics/rattle), a
Rust-like language whose compiler checks proofs about the programs it builds.

Ten families of schemes are here: the NIST standards ML-KEM, ML-DSA and
SLH-DSA, the stateful signatures LMS and XMSS, and Falcon, FrodoKEM, NTRU,
NTRU Prime and HQC, with the hash functions and AES that they need. Rattle has
proved every crate free of undefined behaviour. The proved programs pass all
7,777 of our checks, most of them against published test vectors. The same
files also build with stable Rust.

> [!WARNING]
> **This is an experiment. Do not use it to protect anything.** It has had no
> audit, and Rattle is itself a research preview with known holes. The proofs
> are about memory safety. They do not show that the results are right or that
> the code runs in constant time.

## Quick start

You need stable Rust, on any system:

```sh
git clone https://github.com/jiayaoqijia/pqc-rattle
cd pqc-rattle
tools/test.sh
```

That builds everything, runs all the known-answer tests, and then calls every
scheme with about 50,000 damaged inputs and 2,550 of the wrong length. Each
line should end in `0 failed`, `0 accepted` or `0 panics`.

This is ML-KEM from Rust, with `mlkem` as a dependency:

```rust
// In real use, each of these 32-byte seeds has to come from a secure generator.
let (d, z, m) = ([1; 32], [2; 32], [3; 32]);
let p = mlkem::MLKEM768;
let (public, secret) = mlkem::keygen(&p, &d, &z);
let (ciphertext, theirs) = mlkem::encaps(&p, &public, &m).expect("a valid public key");
let ours = mlkem::decaps(&p, &secret, &ciphertext).expect("the right lengths");
assert_eq!(ours, theirs);
```

All randomness comes from the caller, as it does here. These are the
"internal" or derandomized functions of the standards.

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

Also:

- `tests/` has a known-answer test for each scheme, and `tests/hostile`, which
  calls them all with damaged input.
- `vectors/` has the known answers. [Its README](vectors/README.md) says where
  they come from and what they leave out.
- `tools/` has `test.sh` and the scripts that made the vector files.

The sources are in Rattle's Rust dialect (`.rs` files): plain loops, arrays
and `Vec<u8>`, without iterators, traits, generics or `unsafe`.

## Status

Each cell says what was actually run. "rustc" is stable rustc 1.100 on macOS
arm64 and nightly 2026-08-15 on x86-64 Linux, in release mode with overflow
checks on. Both gave the same results. "Rattle" is the executable of a proved
Bazel build with `o3 = True`, made with Rattle's own compiler (commit
3237c1496) on x86-64 Linux.

| Scheme | Parameter sets | Ported | Vectors pass under rustc | Vectors pass under Rattle | Proved build | Contracts proved |
|---|---|---|---|---|---|---|
| Hash kernels | SHA3-256/512, SHAKE128/256, SHA-256/512, HMAC | yes | yes, 872 checks | yes, 872 checks | yes | none written |
| ML-KEM | 512, 768, 1024 | yes | yes, 513 checks | yes, 513 checks | yes | none written |
| ML-DSA | 44, 65, 87 | yes | yes, 917 checks | yes, 917 checks | yes | none written |
| SLH-DSA | SHA2 and SHAKE, 128s/128f/192s/192f/256s/256f | yes | yes, 108 checks | yes, 108 checks | yes | none written |
| LMS / HSS | SHA-256 and SHAKE256, n = 32 and 24, W1/2/4/8, H5 to H25 | yes | yes, 499 checks (see limits) | yes, 499 checks | yes | none written |
| XMSS | all 21 sets of RFC 8391 and SP 800-208 | yes | yes, 224 checks (see limits) | yes, 224 checks | yes | none written |
| XMSS^MT | all 56 sets of RFC 8391 and SP 800-208 | yes | yes, 528 checks (see limits) | yes, 528 checks | yes | none written |
| Falcon | 512, 1024 | yes | yes, 3000 checks | yes, 3000 checks | yes | none written |
| FrodoKEM, eFrodoKEM | 640, 976, 1344, each with AES and SHAKE | yes | yes, 96 checks | yes, 96 checks | yes | none written |
| NTRU | hps2048509, hps2048677, hps4096821, hps40961229, hrss701, hrss1373 | yes | yes, 420 checks | yes, 420 checks | yes | none written |
| NTRU Prime | sntrup and ntrulpr 653, 761, 857, 953, 1013, 1277 | yes | yes, 420 checks | yes, 420 checks | yes | none written |
| HQC | 1, 3, 5 | yes | yes, 180 checks | yes, 180 checks | yes | none written |

"Proved build" means that Rattle checked a proof that the test program, with
every crate below it, has no undefined behaviour. No module is left out of the
proof. It does not mean that the answers are right, or that the code never
panics or always ends. Nobody has written contracts for that yet, so the tests
are the only evidence of it.

"See limits" refers to [vectors/README.md](vectors/README.md).

## Who uses these schemes

The chains and most of the web products below come from
[PQ Tracker](https://pqtracker.xyz) as it stood on 19 December 2026. We have
not checked each entry ourselves, and this changes every week. None of these
projects uses the code in this repository.

| Scheme here | Chains: live on a main network | Chains: test networks and prototypes | Web and apps |
|---|---|---|---|
| ML-KEM-768 | Bittensor (hiding pending transactions). With X25519: Filecoin nodes, NEAR's MPC nodes, one Internet Computer subnet | | With X25519, for TLS: Chrome, Edge, Firefox, Safari, Cloudflare, Fastly, Akamai, CloudFront, Google Cloud, Azure Front Door, OpenSSL, Go, NGINX, HAProxy. Also [OpenSSH](https://www.openssh.com/pq.html) and [Signal](https://signal.org/blog/spqr/) |
| ML-KEM-1024 | With X25519: Zcash's Zakura nodes, opt-in | Zakura nodes | |
| ML-DSA-44 | Bittensor (block and finality votes), Stellar (contracts) | Tezos, XRP Ledger, BNB Smart Chain, Conflux | Let's Encrypt account keys, DigiCert private certificates |
| ML-DSA-65 | Sui, NEAR, Bittensor, ArcBlock and Dora Vota accounts; Stellar and Robinhood Chain contracts | X Layer, XRP Ledger, Polygon | DigiCert private certificates |
| ML-DSA-87 | Stellar (contracts) | | DigiCert private certificates |
| SLH-DSA-SHA2-128s | ArcBlock accounts; Arc, Bitcoin Cash and Robinhood Chain contracts | Aptos, XRP Ledger, Polygon, Conflux | |
| SLH-DSA-SHAKE-128s | Bittensor | Tempo | |
| Falcon-512 | Bittensor accounts; contracts on Starknet, Solana, Hyperliquid and Bitcoin Cash | TRON, XRP Ledger, Conflux | |
| Falcon-1024 | Algorand (accounts and State Proofs), Bittensor | | |
| LMS | Bitcoin Cash (contracts) | | |
| sntrup761 | | | With X25519: [OpenSSH](https://www.openssh.com/pq.html), its default from 9.0 until ML-KEM replaced it in 10.0 |

Chrome and Cloudflare also accept ML-DSA certificates, in private PKIs and from
origin servers. The contracts are often experiments by third parties, and some
are known only from what their makers say. Many more chains have drafts or
plans, mostly for ML-DSA and SLH-DSA. We found no user of FrodoKEM, NTRU or HQC
in these sources.

The same scheme does not always mean the same bytes. Algorand has its own
deterministic Falcon with another signature format, some Falcon contracts use
another hash function, and each chain decides what exactly is signed. Nothing
here has been tested against a chain's own transactions.

### What they use that is not here

- **X25519**, and so the hybrid key exchanges X25519MLKEM768, X25519MLKEM1024
  and X-Wing. Only their ML-KEM half is here. X-Wing is planned by Arc and
  Canton.
- **leanSPHINCS and leanXMSS**: Ethereum's plans for accounts and consensus,
  which Optimism, Filecoin, Ethereum Classic and others mean to follow. A few
  contracts on Ethereum and Gnosis Chain already check leanSPHINCS.
- **SHRINCS**: Bitcoin's draft BIP 363, and the validators of XRP Ledger's test
  network.
- **Bonsai** (Zcash, live) and **UOV** (XRP Ledger's test network).
- **Other forms of schemes that are here**: Pearl's XMSS with trees of height 5
  (live), which RFC 8391 does not define; Decred's sntrup4591761 (live), from
  before round 3; Starknet's SLH-DSA with BLAKE2s; and Kyber, the forerunner of
  ML-KEM, which the published designs of
  [iMessage](https://security.apple.com/blog/imessage-pq3/) and
  [Signal's handshake](https://signal.org/docs/specifications/pqxdh/) name.
- **One-time signatures and early proposals**: Winternitz (Solana), Lamport
  (Stacks), WOTS+C (Kaspa), Ax (Solana) and Raccoon-G (Dogecoin).

We have not checked which XMSS parameters Tezos tests.

## Building with Rattle

This needs x86-64 Linux and [Bazel](https://bazel.build) 9.3.1.

1. Clone Rattle next to this repository, and check out the commit that this
   one was tested with:

   ```sh
   git clone https://github.com/anthropics/rattle ../rattle
   git -C ../rattle checkout 3237c1496
   ```

2. Build its compiler, as
   [its README](https://github.com/anthropics/rattle/blob/main/rattle/README.md#bootstrapping)
   says. This takes hours.
3. Build and prove everything here, then run a test:

   ```sh
   bazel build //crates/... //tests/...
   bazel-bin/tests/mlkem/mlkem_kat vectors/mlkem.txt
   ```

The first build also checks the proofs of Rattle's standard library, and took
16 minutes on 8 cores. Later ones take seconds.

## Security notes

- **Timing is not verified.** Rattle gives no constant-time guarantee and
  has no intrinsics. The lattice code avoids secret-dependent branches,
  divisions and table lookups where the algorithms call for it (Barrett
  and special-form reductions, masked selects, a masked comparison in
  decapsulation), but no proof or test covers what the compiler emits. We did
  search the programs that Rattle built for division instructions, and found
  none on a secret outside Falcon's key generation.
- **Known variable time**: Falcon key generation, whose integers have a
  length that depends on the key, and the sampling of HQC's secret
  vectors, whose rejections its format fixes.
- **No secret is wiped** from memory after use.
- **LMS, HSS, XMSS and XMSS^MT are stateful.** Signing twice with the same
  index breaks them. The signing functions take the index or state and
  return the next one; storing it safely is the caller's job.
- **Secret keys are trusted.** Signing and decapsulation check the length of
  a secret key, but mostly not whether its parts belong together. With a
  malformed one they don't panic, but what they return means nothing. Falcon
  signing does refuse such a key, and ML-DSA signing refuses one whose
  coefficients are out of range. Verification and encapsulation check the
  public keys that they get.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contracts that prove a scheme correct
would be the most valuable addition.

## Licence

[Apache License 2.0](LICENSE). Parts of Falcon follow code under the MIT
licence, and the test vectors have terms of their own:
[THIRD_PARTY.md](THIRD_PARTY.md) lists them all.
