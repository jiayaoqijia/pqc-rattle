<p align="center">
  <img src="docs/logo.svg" width="112" alt="" />
</p>

<h1 align="center">pqc-rattle</h1>

<p align="center">
  <strong>Post-quantum cryptography in Rattle, proved memory safe down to the executable</strong>
</p>

<p align="center">
  <a href="#formal-verification"><img src="https://img.shields.io/badge/memory_safety-proved-brightgreen.svg" alt="Memory safety: proved"></a>
  <a href="#testing"><img src="https://img.shields.io/badge/known--answer_checks-17%2C665_passed-brightgreen.svg" alt="Known-answer checks: 17,665 passed"></a>
  <a href="#security"><img src="https://img.shields.io/badge/status-research%2C_unaudited-orange.svg" alt="Status: research, unaudited"></a>
  <a href="#licence"><img src="https://img.shields.io/badge/license-GPL--3.0-blue.svg" alt="License: GPL-3.0"></a>
</p>

<p align="center">
  <a href="#quick-start"><img src="https://img.shields.io/badge/also_builds_with-stable_Rust-555.svg?logo=rust" alt="Also builds with stable Rust"></a>
  <a href="#building-with-rattle"><img src="https://img.shields.io/badge/proofs_on-x86--64_Linux-555.svg?logo=linux&logoColor=white" alt="Proofs on x86-64 Linux"></a>
  <img src="https://img.shields.io/badge/dependencies-none-555.svg" alt="Dependencies: none">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> &middot;
  <a href="#schemes">Schemes</a> &middot;
  <a href="#who-uses-these-schemes">Who uses them</a> &middot;
  <a href="#usage">Usage</a> &middot;
  <a href="#formal-verification">Verification</a> &middot;
  <a href="#security">Security</a> &middot;
  <a href="#testing">Testing</a> &middot;
  <a href="#design">Design</a> &middot;
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

pqc-rattle implements post-quantum key exchange and signatures in
[Rattle](https://github.com/anthropics/rattle), a Rust-like language whose
compiler checks proofs about the programs it builds. It has the NIST
standards, other candidates of NIST's competition, and the schemes that
blockchains are adopting. The same files also build with stable Rust.

> [!WARNING]
> **This is an experiment. Do not use it to protect anything.** It has had no
> audit, and Rattle is itself a research preview with known holes. The proofs
> are about memory safety. They do not show that the results are right or that
> the code runs in constant time.

## Highlights

- **Broad.** ML-KEM, ML-DSA and SLH-DSA, the hybrids that TLS and SSH use,
  stateful hash-based signatures, Falcon, HQC, and newer schemes such as
  leanSPHINCS, SHRINCS and Bonsai.
- **Proved.** Rattle has checked that all 22 test programs, with every scheme
  in them, have no undefined behaviour. No module is left out, and no axiom is
  added. [SOUNDNESS.md](SOUNDNESS.md) says what that is worth.
- **Tested against others.** 17,665 checks, most of them against answers from
  NIST, Wycheproof, RFCs or another implementation. Another 55,000 calls pass
  damaged input, and none panics.
- **Plain.** No dependencies, no `unsafe`, no build scripts and no assembly.
  Loops, arrays and `Vec<u8>` only, so you can read the code next to the
  specification.

## Quick start

You need stable Rust, on any system:

```sh
git clone https://github.com/jiayaoqijia/pqc-rattle
cd pqc-rattle
tools/test.sh
```

That builds everything, runs all known-answer tests, and then calls every
scheme with damaged input. Each line should end in `0 failed`, `0 accepted` or
`0 panics`. It takes a few minutes, most of them for the trees of XMSS.

To check the proofs too, see [Building with Rattle](#building-with-rattle).

## Schemes

Every scheme has all its operations: key generation, then encapsulation and
decapsulation, or signing and verification. "Checks" counts the known-answer
checks in the tests. All of them pass under stable rustc, on macOS (arm64) and
Linux (x86-64), and in the programs that Rattle built and proved.

What each one relies on:

```mermaid
flowchart TB
  subgraph kem["Key exchange"]
    direction TB
    k1["<b>Lattices</b><br/>ML-KEM, Kyber, FrodoKEM,<br/>NTRU, NTRU Prime"]
    k2["<b>Codes</b><br/>HQC"]
  end
  subgraph sig["Signatures"]
    direction TB
    s1["<b>Lattices</b><br/>ML-DSA, Falcon,<br/>Raccoon-G"]
    s2["<b>Hashes</b><br/>SLH-DSA, Bonsai,<br/>leanSPHINCS"]
    s3["<b>Hashes, with state</b><br/>LMS, HSS, XMSS,<br/>leanXMSS, SHRINCS"]
    s4["<b>Hashes, one-time</b><br/>Winternitz, WOTS+C,<br/>Lamport"]
    s5["<b>Quadratic equations</b><br/>UOV"]
  end
  kem ~~~ sig
```

### Key exchange

| Scheme | Parameter sets | Follows | Crate | Checks |
|---|---|---|---|---:|
| **ML-KEM** | 512, 768, 1024 | FIPS 203[^fips203] | [`mlkem`](crates/mlkem) | 513 |
| **Hybrids with X25519** | X25519MLKEM768, X25519MLKEM1024, mlkem768x25519-sha256, sntrup761x25519-sha512, X-Wing | RFC 10024 for TLS, RFC 10042 and RFC 9941 for SSH, X-Wing's draft, Zakura[^hybrids] | [`hybrid`](crates/hybrid) | 108 |
| X25519 | | RFC 7748 | [`x25519`](crates/x25519) | 1,048 |
| HQC | 1, 3, 5 | reference code of 2026-10-12[^hqc] | [`hqc`](crates/hqc) | 180 |
| FrodoKEM, eFrodoKEM | 640, 976, 1344, each with AES or SHAKE | ISO submission, and round 3[^frodo] | [`frodo`](crates/frodo) | 96 |
| NTRU | HPS 2048509, 2048677, 4096821, 40961229; HRSS 701, 1373 | round 3[^ntru] | [`ntru`](crates/ntru) | 420 |
| NTRU Prime | sntrup and ntrulpr 653, 761, 857, 953, 1013, 1277 | round 3[^ntruprime] | [`ntruprime`](crates/ntruprime) | 420 |
| sntrup4591761 | | the paper of 2017[^ntruprime] | [`ntruprime`](crates/ntruprime) | 208 |
| Kyber | 512, 768, 1024 | round 3, before ML-KEM | [`mlkem`](crates/mlkem) | 240 |

A hybrid runs X25519 beside the post-quantum scheme, so an attacker has to
break both. This is X25519MLKEM768, as browsers use it in TLS 1.3:

```mermaid
sequenceDiagram
  participant C as Client
  participant S as Server
  Note over C: ML-KEM-768 keygen<br/>X25519 key pair
  C->>S: ML-KEM public key, X25519 public key (1,216 bytes)
  Note over S: ML-KEM-768 encaps<br/>X25519 key pair
  S->>C: ML-KEM ciphertext, X25519 public key (1,120 bytes)
  Note over C: ML-KEM-768 decaps
  Note over C,S: secret = ML-KEM secret, then X25519 secret (64 bytes)
```

### Signatures

| Scheme | Parameter sets | Follows | Crate | Checks |
|---|---|---|---|---:|
| **ML-DSA** | 44, 65, 87; pure, pre-hash and external-mu | FIPS 204[^fips204] | [`mldsa`](crates/mldsa) | 917 |
| **SLH-DSA** | all 12; pure and pre-hash | FIPS 205[^fips205] | [`slhdsa`](crates/slhdsa) | 108 |
| **LMS, HSS** | SHA-256 and SHAKE256, n = 24 and 32, W1 to W8, H5 to H25 | RFC 8554, RFC 9858, SP 800-208[^sp800208] | [`lms`](crates/lms) | 499 |
| **XMSS, XMSS^MT** | all 21 and all 56 | RFC 8391, SP 800-208[^sp800208] | [`xmss`](crates/xmss) | 752 |
| Falcon | 512, 1024 | round 3, not FN-DSA[^falcon] | [`falcon`](crates/falcon) | 3,000 |
| UOV | Ip, Is, III, V | round 3 reference code[^uov] | [`uov`](crates/uov) | 800 |

Most of the signature schemes here rest on nothing but a hash function.
They start from a key that can sign once, and build up from there:

```mermaid
flowchart LR
  hash["<b>Hash function</b><br/>SHA-2, SHA-3,<br/>Keccak, BLAKE"]
  once["<b>One-time keys</b><br/>Winternitz,<br/>WOTS+C, Lamport"]
  tree["<b>Trees of them,<br/>with a counter</b><br/>LMS, HSS, XMSS,<br/>leanXMSS, SHRINCS"]
  few["<b>Trees over few-time<br/>keys, no counter</b><br/>SLH-DSA, Bonsai,<br/>leanSPHINCS"]
  hash --> once --> tree --> few
```

### Signatures from blockchains

Most of these are drafts, and their formats may still change. Each crate says
at its top which commit it follows.

| Scheme | From | What it is | Crate | Checks |
|---|---|---|---|---:|
| leanSPHINCS, leanXMSS | Ethereum[^lean] | SLH-DSA and XMSS made small with Keccak-256 | [`lean`](crates/lean) | 304 |
| SHRINCS | Bitcoin, draft BIP 363[^shrincs] | short signatures with state, and a fallback without | [`shrincs`](crates/shrincs) | 551 |
| Bonsai | Zcash, ZIP 273 and 274[^bonsai] | a relative of SLH-DSA with 20-byte nodes | [`bonsai`](crates/bonsai) | 795 |
| SLH-DSA with BLAKE2s | Starknet[^starknet] | two sets that are not in FIPS 205 | [`slhdsa`](crates/slhdsa) | 101 |
| Raccoon-G-44 | Dogecoin[^raccoong] | a lattice scheme with child keys | [`raccoong`](crates/raccoong) | 332 |
| Winternitz | Solana[^winternitz] | one-time | [`winternitz`](crates/winternitz) | 94 |
| WOTS+C | Kaspa, an open pull request[^wotsc] | one-time | [`wotsc`](crates/wotsc) | 233 |
| Lamport | Stacks, a prototype[^lamport] | one-time | [`lamport`](crates/lamport) | 3,092 |

### Building blocks

[`sha3`](crates/sha3) (SHA-3, SHAKE, Keccak-256),
[`sha2`](crates/sha2) (SHA-256, SHA-512, HMAC, MGF1),
[`blake2`](crates/blake2) (BLAKE2b and BLAKE2s),
[`blake3`](crates/blake3),
[`aes`](crates/aes) (AES-128 and 256, bitsliced) and
[`sort`](crates/sort) (sorting with a fixed pattern of comparisons).
The hash functions have 872 checks of their own, and BLAKE2 another 1,982.

## Who uses these schemes

Chains and most web products come from [PQ Tracker](https://pqtracker.xyz) as
it stood on 19 December 2026. We have not checked each entry, and this changes
every week. **None of these projects uses the code in this repository.**

| Scheme | Live on a main network | Test networks, prototypes and plans | Web and apps |
|---|---|---|---|
| ML-KEM-768 | Bittensor (hiding pending transactions) | Tempo | [Signal](https://signal.org/blog/spqr/) |
| X25519MLKEM768 | Links between nodes of Filecoin, NEAR's MPC network and one Internet Computer subnet | Tempo | Chrome, Edge, Firefox, Safari, Cloudflare, Fastly, Akamai, CloudFront, Google Cloud, Azure Front Door, OpenSSL, Go, NGINX, HAProxy |
| X25519MLKEM1024 | Zcash's Zakura nodes, opt-in | | |
| mlkem768x25519-sha256 | | | [OpenSSH](https://www.openssh.com/pq.html), its default since 10.0 |
| sntrup761x25519-sha512 | | | OpenSSH, its default from 9.0 until then |
| X-Wing | | Arc and Canton (plans) | |
| Kyber | | | The published designs of [iMessage](https://security.apple.com/blog/imessage-pq3/) and [Signal's handshake](https://signal.org/docs/specifications/pqxdh/) |
| sntrup4591761 | Decred (mixing of coins) | | |
| ML-DSA-44 | Bittensor (block and finality votes), Stellar (contracts) | Tezos, XRP Ledger, BNB Smart Chain, Conflux | Let's Encrypt account keys, DigiCert private certificates |
| ML-DSA-65 | Sui, NEAR, Bittensor, ArcBlock and Dora Vota accounts; Stellar and Robinhood Chain contracts | X Layer, XRP Ledger, Polygon | DigiCert private certificates |
| ML-DSA-87 | Stellar (contracts) | | DigiCert private certificates |
| SLH-DSA-SHA2-128s | ArcBlock accounts; Arc, Bitcoin Cash and Robinhood Chain contracts | Aptos, XRP Ledger, Polygon, Conflux | |
| SLH-DSA-SHAKE-128s | Bittensor | Tempo | |
| SLH-DSA with BLAKE2s | Starknet (opt-in accounts of one wallet) | | |
| Falcon-512 | Bittensor accounts; contracts on Starknet, Solana, Hyperliquid and Bitcoin Cash | TRON, XRP Ledger, Conflux | |
| Falcon-1024 | Algorand (accounts and State Proofs), Bittensor | | |
| LMS | Bitcoin Cash (contracts) | | |
| leanSPHINCS | Contracts on Ethereum and Gnosis Chain | Ethereum's plan for accounts, which Optimism, Filecoin, Ethereum Classic and others mean to follow | |
| leanXMSS | | Ethereum's plan for consensus; Tempo, Filecoin | |
| SHRINCS | | Bitcoin (draft BIP 363), XRP Ledger's validators | |
| Bonsai | Zcash (transparent addresses) | | |
| UOV | | XRP Ledger | |
| Raccoon-G-44 | | Dogecoin (published in transactions, not enforced) | |
| Winternitz | | Solana | |
| WOTS+C | | Kaspa | |
| Lamport | | Stacks (one transfer, through a contract) | |

Chrome and Cloudflare also accept ML-DSA certificates, in private PKIs and from
origin servers. The contracts are often experiments by third parties, and some
are known only from what their makers say. We found no user of FrodoKEM, NTRU
or HQC in these sources.

**The same scheme does not always mean the same bytes.** Some Falcon contracts
use another hash function, contracts that check leanSPHINCS may have older
parameters, and each chain decides what exactly is signed. Nothing here has
been tested against a chain's own transactions, except for two handshakes
recorded by Zcash's Zakura nodes.

**Not here:** Algorand's deterministic Falcon, whose signatures have another
format; the XMSS trees of height 5 of Pearl (live) and of height 8 on Solana;
the XMSS that Tezos tests; the hybrids of TLS with P-256 and P-384; and Ax on
Solana, for which we found no specification.

## Usage

Add a crate from a checkout, or straight from Git:

```toml
[dependencies]
mlkem = { git = "https://github.com/jiayaoqijia/pqc-rattle" }
```

```rust
// In real use, each of these 32-byte seeds has to come from a secure generator.
let (d, z, m) = ([1; 32], [2; 32], [3; 32]);
let p = mlkem::MLKEM768;
let (public, secret) = mlkem::keygen(&p, &d, &z);
let (ciphertext, theirs) = mlkem::encaps(&p, &public, &m).expect("a valid public key");
let ours = mlkem::decaps(&p, &secret, &ciphertext).expect("the right lengths");
assert_eq!(ours, theirs);
```

[tour.rs](skills/pqc-rattle/references/tour.rs) has a working call like this
for every scheme. Run it with `cargo run --release -p tour`.

Keys, ciphertexts and signatures are byte strings in the format of the
specification. Bad input gives `None` or `false`, never a panic. The comments
at the top of each crate say what it expects.

### Skills for coding agents

[`skills/`](skills) has two skills, in the common `SKILL.md` format:

| Skill | For |
|---|---|
| [`pqc-rattle`](skills/pqc-rattle/SKILL.md) | Picking a scheme, calling it, and avoiding the usual mistakes |
| [`pqc-rattle-dev`](skills/pqc-rattle-dev/SKILL.md) | Adding a scheme here, testing it and proving it |

In Claude Code, install both with:

```text
/plugin marketplace add jiayaoqijia/pqc-rattle
/plugin install pqc-rattle@pqc-rattle
```

For other agents, copy the two folders to where yours looks for skills.

### Which scheme should I use?

None of this code, for anything that matters. For study or tests of something
new, start with the NIST standards: ML-KEM with X25519 for key exchange, and
ML-DSA or SLH-DSA for signatures. The others are here for systems that already
use them.

### Do I need Rattle?

No. With `cargo` you get ordinary Rust, compiled by rustc, with the same tests.
Only the build with Rattle comes with a proof. For seven of the schemes, rustc
also adds [branches on secrets](#timing) that the source doesn't have.

### Why do I have to pass in the randomness?

The functions here are the "internal" or derandomized ones of the standards.
That way the tests can compare every byte with known answers. It also means
that the quality of your random bytes is up to you.

### Does it work without the standard library?

Not now. Keys and signatures are returned as `Vec<u8>`, and there is no
`no_std` build.

### How fast is it?

There are no benchmarks yet. The code is portable, without assembly or vector
instructions, and was written to be read. Expect it to be slower than
libraries such as [mlkem-native](https://github.com/pq-code-package/mlkem-native).

### Is Falcon here the same as FN-DSA?

No. FIPS 206 was not final when this was written, so this is Falcon as
submitted to round 3. The formats will differ.

## Formal verification

For each program in `tests/`, Rattle checked a proof that no input can make it
read or write out of bounds, use freed memory, or run into any other undefined
behaviour. The proof covers every crate below the program and reaches down to
the x86-64 executable. The compiler found these proofs by itself: nobody had to
write one.

```mermaid
flowchart LR
  src["Source<br/>crates/ and tests/"] --> front["Rattle's front end"]
  front --> backend["Verified backend"]
  front --> gen["Proof generator"]
  backend --> exe["x86-64 executable"]
  exe --> antt{"AnTT checks<br/>the proof"}
  gen --> antt
  antt -- accepted --> verdict["NAME.verdict<br/>no undefined behaviour"]
  antt -- refused --> fail["The build fails"]
  classDef trusted stroke:#d97706,stroke-width:3px
  class front,antt trusted
```

You have to trust the parts with an orange border, along with the definitions
and the model of the machine that the proof is about. A mistake in the proof
generator can't give a false proof, since AnTT would refuse it.

| Property | Evidence |
|---|---|
| No undefined behaviour | **Proved**, for the programs that Rattle builds |
| Right results | Tested only |
| No panics, whatever the input | Tested only |
| Always ends | Not shown |
| Constant time | Not shown; see [Timing](#timing) |

For each scheme:

| Scheme | Memory safety | Results compared with | Timing, in the source | Caveats |
|---|---|---|---|---|
| ML-KEM | Proved | NIST's ACVP files, Wycheproof[^wycheproof] | Fixed | |
| ML-DSA | Proved | NIST's ACVP files, Wycheproof | Retries | |
| SLH-DSA | Proved | NIST's ACVP files | Fixed | |
| SLH-DSA with BLAKE2s | Proved | starknet.js | Fixed | Draft |
| LMS, HSS | Proved | NIST's ACVP files, RFC 8554, RFC 9858 | Fixed | State |
| XMSS, XMSS^MT | Proved | The reference code | Fixed | State |
| X25519 | Proved | RFC 7748, Wycheproof | Fixed | Not post-quantum |
| Hybrids | Proved | OpenSSL, OpenSSH, Zakura's handshakes, X-Wing's draft | Fixed | |
| HQC | Proved | Known answers of the submission | Retries | Draft |
| FrodoKEM | Proved | Known answers of the submission | Fixed | |
| NTRU | Proved | Known answers of the submission | Fixed | |
| NTRU Prime | Proved | Known answers of the submission | Retries | |
| sntrup4591761 | Proved | Decred's test data | Retries | Old, Open refusal |
| Kyber | Proved | Known answers of the submission | Fixed | Old |
| Falcon | Proved | Known answers of the submission | **Varies** | Draft |
| UOV | Proved | The reference code | Retries | Draft |
| leanSPHINCS | Proved | The Ethereum Foundation's Python code | Retries | Draft, Limit |
| leanXMSS | Proved | The Ethereum Foundation's Python code | Retries | Draft, State |
| SHRINCS | Proved | The draft BIP's Python code | Fixed | Draft, State, Limit |
| Bonsai | Proved | The reference code | Retries | Draft, Limit |
| Raccoon-G-44 | Proved | libdogecoin | Retries | Draft |
| Winternitz | Proved | Test data of solana-winternitz | Fixed | Once |
| WOTS+C | Proved | The code of Kaspa's pull request | Fixed | Draft, Once |
| Lamport | Proved | One published example, the rest made here | Fixed | Draft, Once |

**Memory safety** is proved for the test program of the scheme, as Rattle
compiles it. Your own program gets its own proof, and a build by `cargo` gets
none. **Results** are tested and not proved.

**Timing** is about the source, and not proved. [Below](#timing) is what
compilers make of it:

- *Fixed*: no branch, table index or division depends on a secret.
- *Retries*: the same, except that some values are drawn again until a condition
  holds, as the scheme's specification says. How often can depend on secrets.
- *Varies*: the time of key generation depends on the key. Signing is *Retries*.

The other caveats:

- *Draft*: the format may still change, or the final standard differs.
- *Old*: replaced by a newer scheme, and here for what still uses it.
- *State*: the signer keeps a counter or an index. Using one twice breaks the
  key.
- *Once*: a key signs one message. A second one breaks it.
- *Limit*: a key allows fewer signatures than one of SLH-DSA.
- *Open refusal*: decapsulation returns `None` for a damaged ciphertext, where
  the others return a secret that is useless to the attacker.

Formal verification is never absolute. [SOUNDNESS.md](SOUNDNESS.md) lists what
is proved, what is assumed and what is known to be missing. The caveats in
Rattle's own
[threat model](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md)
apply here too.

## Security

This code has had no independent audit. The known weaknesses are:

- **Timing is not verified**, and `cargo` builds of some schemes do branch on
  secrets. See [Timing](#timing).
- **No secret is wiped** from memory after use.
- **Some keys must not be used twice.** Winternitz, WOTS+C and Lamport keys
  sign once. LMS, HSS, XMSS, XMSS^MT, leanXMSS and SHRINCS have a counter or
  an index, and signing twice with the same one breaks them. Storing it safely
  is the caller's job.
- **Some keys wear out.** leanSPHINCS, Bonsai and the stateless half of
  SHRINCS allow fewer signatures than SLH-DSA does. Their crates say how many,
  and nothing counts them for you.
- **Secret keys are trusted.** Signing and decapsulation check the length of
  a secret key, but mostly not whether its parts belong together. With a
  malformed one they don't panic, but what they return means nothing.
  Verification and encapsulation check the public keys that they get.
- **Other attacks** are out of scope: power and electromagnetic side channels,
  speculative execution, and faults.

Please report vulnerabilities in private, as [SECURITY.md](SECURITY.md) says.

### Timing

Rattle gives no guarantee about timing, and neither does rustc. We avoid
branches, divisions and table lookups that depend on secrets where a scheme
allows it. What can't be avoided:

- Falcon's key generation works with integers whose length depends on the key.
- ML-DSA and HQC draw a value of a secret vector again if it doesn't fit, HQC
  also in each decapsulation. Raccoon-G does the same for its keys and
  signatures. NTRU Prime and sntrup4591761 may need several tries for a key.
- ML-DSA, Falcon, UOV, Bonsai, leanSPHINCS and leanXMSS try until a signature
  fits.
- ML-DSA uses the challenge of each try as table indices, also of those that it
  throws away.

Compilers can add branches of their own. So on 2026-12-19 we marked the secrets
as undefined in [Valgrind](https://valgrind.org/docs/manual/mc-manual.html), on
x86-64, and looked at each branch and each address that depends on one. We left
out those that only depend on what a signature or public key shows anyway:

| Build | Beyond what is listed above |
|---|---|
| Rattle | Only checks that stop the program, such as for overflow. They never fired |
| `cargo`, with rustc 1.99 nightly | **Branches on secrets in seven schemes** |

The seven are HQC, FrodoKEM, NTRU, NTRU Prime (so also the hybrid that uses it),
Falcon signing, UOV signing and ML-DSA key generation. In HQC, rustc branches on
single bits of the secret key. In all four key exchanges, it branches on whether
a ciphertext was valid, which is what they try to hide. **Don't use a `cargo`
build of these seven where someone can measure how long it takes.**

This was one look, with one or a few inputs for each function and one version of
each compiler. It is not a proof. It doesn't cover Falcon's key generation, or
instructions whose own time depends on their input. We did search the programs
that Rattle built for divisions, and found none on a secret outside Falcon's key
generation. [vectors/README.md](vectors/README.md#checked-once) says what ran.

## Testing

The table under [Formal verification](#formal-verification) says what the
results of each scheme are compared with, and the tables of
[Schemes](#schemes) count the checks.
[vectors/README.md](vectors/README.md) says where each file comes from and what
it leaves out. It also lists larger comparisons that were run once, such as
150,000 with OpenSSL.

To run one test, or more rounds of damaged input:

```sh
cargo run --release -p mlkem-kat -- vectors/mlkem.txt
tools/test.sh 200
```

There is no CI, to save its cost. Run the tests yourself before you rely on a
commit.

## Design

One set of source files goes through two compilers, and both results have to
pass the same vectors:

```mermaid
flowchart LR
  src["crates/<br>one source"] --> rattle["Rattle<br>x86-64 Linux"]
  src --> rustc["stable rustc<br>any system"]
  rattle --> proved["proved programs"]
  rustc --> plain["ordinary programs"]
  vectors["vectors/<br>known answers"] --> proved
  vectors --> plain
  rustc --> hostile["tests/hostile<br>damaged input"]
```

Some schemes build on others, and all of them on a few shared parts:

```mermaid
flowchart TB
  subgraph combined["Built on other schemes"]
    hybrid
    shrincs
    raccoong
  end
  subgraph schemes["Schemes"]
    mlkem
    ntruprime
    slhdsa
    falcon
    others["mldsa, lms, xmss, hqc, frodo, ntru, uov,<br/>lean, bonsai, winternitz, wotsc, lamport"]
  end
  subgraph blocks["Shared parts"]
    x25519
    hashes["sha2, sha3, blake2, blake3"]
    small["aes, sort"]
  end
  hybrid --> mlkem & ntruprime & x25519
  shrincs --> slhdsa
  raccoong -- "floating-point code" --> falcon
  schemes --> hashes & small
```

| Folder | Contents |
|---|---|
| [`crates/`](crates) | The schemes and what they build on. `nistrng` and `katfile` are for the tests, except that Raccoon-G expands its seeds with `nistrng` |
| [`tests/`](tests) | A known-answer test for each scheme, and `tests/hostile` |
| [`vectors/`](vectors) | The known answers, as plain text |
| [`tools/`](tools) | `test.sh`, and the programs that made the vectors |
| [`skills/`](skills) | Skills for coding agents, with an example for each scheme |

The sources use little of the language, so that both compilers take them: no
iterators, traits, generics or `unsafe`. [CONTRIBUTING.md](CONTRIBUTING.md) has
the rules.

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
3. Build and prove everything here:

   ```sh
   bazel build //crates/... //tests/...
   ```

   It should end with `INFO: Build completed successfully` and exit status 0.
   Anything else means that a proof is missing.
4. Run a test, in the program that was proved:

   ```console
   $ bazel-bin/tests/mlkem/mlkem_kat vectors/mlkem.txt
   mlkem: 390 passed, 0 failed
   ```

We used a virtual machine with 8 cores of a 2.2 GHz Xeon and 32 GB of memory,
and allowed Bazel 26 GB (`--local_resources=memory=26000`). The first build
also checks the proofs of Rattle's standard library, and took 16 minutes.
Later ones take seconds to a few minutes.

## Have a question?

For bugs, questions and ideas, please open a GitHub issue. For anything that
could be a security problem, use the private form in
[SECURITY.md](SECURITY.md) instead.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The most valuable addition would be
contracts that prove a scheme correct, starting with the hash functions.

## Licence

[GNU General Public License, version 3](LICENSE). If you pass on a program that
contains these crates, you have to pass on its whole source code too, under the
same licence. That doesn't apply to programs that you only run yourself.

Some crates follow code under the MIT, ISC or Apache 2.0 licence, as their
`Cargo.toml` says, and the test vectors have terms of their own. Those terms
still hold for those parts. [THIRD_PARTY.md](THIRD_PARTY.md) lists them all.

The layout of this page owes much to
[mlkem-native](https://github.com/pq-code-package/mlkem-native) and
[ETH2030](https://github.com/alt-research/eth2030).

<!-- References -->
[^fips203]: NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final).
[^fips204]: NIST, [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final).
[^fips205]: NIST, [FIPS 205: Stateless Hash-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/205/final).
[^sp800208]: NIST, [SP 800-208: Recommendation for Stateful Hash-Based Signature Schemes](https://csrc.nist.gov/pubs/sp/800/208/final), with [RFC 8391](https://www.rfc-editor.org/rfc/rfc8391) and [RFC 8554](https://www.rfc-editor.org/rfc/rfc8554).
[^hybrids]: `crates/hybrid/src/lib.rs` names the draft or RFC that each one follows.
[^hqc]: [The HQC submission](https://pqc-hqc.org/).
[^frodo]: [FrodoKEM](https://frodokem.org/), and Microsoft's [PQCrypto-LWEKE](https://github.com/microsoft/PQCrypto-LWEKE).
[^ntru]: [NTRU](https://ntru.org/), and its [reference code](https://github.com/jschanck/ntru).
[^ntruprime]: [NTRU Prime](https://ntruprime.cr.yp.to/).
[^falcon]: [Falcon](https://falcon-sign.info/).
[^uov]: [pqov/pqov](https://github.com/pqov/pqov). Keys and signatures of rounds 1 and 2 have other sizes.
[^lean]: [ethereum/lean-sphincs](https://github.com/ethereum/lean-sphincs) and [ethereum/lean-xmss](https://github.com/ethereum/lean-xmss).
[^shrincs]: [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip).
[^bonsai]: [valargroup/bonsai](https://github.com/valargroup/bonsai).
[^starknet]: [starknet-io/starknet.js](https://github.com/starknet-io/starknet.js).
[^raccoong]: [dogecoinfoundation/libdogecoin](https://github.com/dogecoinfoundation/libdogecoin).
[^winternitz]: [blueshift-gg/solana-winternitz](https://github.com/blueshift-gg/solana-winternitz).
[^wotsc]: [kaspanet/rusty-kaspa, pull request 1201](https://github.com/kaspanet/rusty-kaspa/pull/1201).
[^lamport]: [stx-labs/stacks-quantum](https://github.com/stx-labs/stacks-quantum).
[^wycheproof]: [C2SP/wycheproof](https://github.com/C2SP/wycheproof).
