---
name: pqc-rattle
description: Use the pqc-rattle crates for post-quantum key exchange and signatures in Rust or Rattle - ML-KEM, ML-DSA, SLH-DSA, hybrids with X25519, Falcon, HQC, LMS, XMSS, and the schemes of blockchains such as leanSPHINCS, SHRINCS, Bonsai, Raccoon-G, Winternitz, WOTS+C and Lamport. Use it to pick a scheme, add the dependency, write the calls, find key and signature sizes, make or check test vectors, or find out why a signature or ciphertext is refused.
---

# Using pqc-rattle

pqc-rattle is https://github.com/jiayaoqijia/pqc-rattle: one crate per scheme,
without dependencies from elsewhere, for stable Rust and for Rattle.

**Say this before you write code for real use:** it is unaudited research code.
It is not shown to run in constant time, it doesn't wipe secrets, and some
schemes are drafts whose formats will change. Built with `cargo`, seven schemes
branch on secrets: HQC, FrodoKEM, NTRU, NTRU Prime, Falcon signing, UOV signing
and ML-DSA key generation. It suits study, test vectors,
prototypes and cross-checks. For anything that protects something, suggest an
audited library instead.

## Steps

1. Pick the scheme from the table below. If the user talks to an existing
   system, its scheme decides, down to the parameter set and version.
2. Add the crate. Pin a commit, since there are no releases:

   ```toml
   [dependencies]
   mlkem = { git = "https://github.com/jiayaoqijia/pqc-rattle", rev = "COMMIT" }
   ```

3. Copy the function for the scheme from [references/tour.rs](references/tour.rs),
   along with `fresh`. It has a working call of every scheme, and the
   repository's tests run it. Don't guess a signature: argument orders differ.
4. Run it, with a round trip and a case that has to fail. If the user has test
   vectors, compare with them too.

## Which scheme

| Need | Crate | Start with |
|---|---|---|
| Key exchange for something new | `hybrid` | `X25519MLKEM768`, or `xwing` for a plain KEM |
| Only the NIST KEM | `mlkem` | `MLKEM768` |
| Signatures for something new | `mldsa` | `MLDSA65` |
| Signatures that rest on hashes alone | `slhdsa` | `SLH_DSA_SHA2_128S` (small) or `128F` (fast) |
| Firmware signing, with state | `lms`, `xmss` | `LMS_SHA256_M32_H10`, OID 1 |
| SSH | `hybrid` | `MLKEM768X25519_SHA256`, `SNTRUP761X25519_SHA512` |
| Ethereum | `lean` | `sphincs` for accounts, `xmss` for validators |
| Bitcoin, Zcash, Dogecoin drafts | `shrincs`, `bonsai`, `raccoong` | |
| Starknet accounts | `slhdsa` | `SLH_DSA_BLAKE2S_128S` |
| Solana, Kaspa, Stacks, one-time | `winternitz`, `wotsc`, `lamport` | |
| Other KEMs | `hqc`, `frodo`, `ntru`, `ntruprime` | |
| Small signatures, large keys | `uov`, `falcon` | `UOV_IP`, degree 512 |

## What goes wrong

- **Randomness is an argument.** The crates never draw any. Pass fresh bytes
  from the operating system each time, of exactly the length that is asked for.
  Fixed seeds are for tests only, and a reused one can give away the key.
- **The order of keys differs.** Most return `(public, secret)`. `slhdsa` and
  `shrincs` return `(secret, public)`.
- **`None` and `false` are the only errors.** They mean a wrong length, a
  malformed key, or a key that is used up. Check the lengths first, with
  `pk_len()`, `ct_len()` and the like, or the crate's constants.
- **A damaged ciphertext usually gives no error.** Most KEMs return another
  secret instead, by design. Compare through the protocol, never by asking
  whether `decaps` failed. sntrup4591761 is the exception.
- **`sntrup_keygen` can return `None` for good input.** Try again with new
  bytes, as the tour does.
- **Falcon's nonce is separate.** Send it along with the signature. The header
  byte is in the signature, but the nonce is not.
- **Some signers take a digest, or a message of fixed length**: 40 bytes for
  `lean`, and 32 for `winternitz`, `wotsc` and `lamport`. Hash first.
- **The context has to match** in `mldsa`, `slhdsa`, `shrincs` and `bonsai`. It
  is part of what is signed, and at most 255 bytes.
- **Falcon is not FN-DSA**, and Kyber is not ML-KEM: their formats don't mix.

## Signers with state

`lms`, `xmss`, `lean::xmss` and `shrincs` break if one leaf signs two messages.
Their functions return the next state, and store nothing. Write code in this
order, and say so in a comment:

1. Sign.
2. Store the new state durably: write, then flush to disk.
3. Only then release the signature.

Never restore a state from a backup or share one between machines. If the user
can't promise that, use `slhdsa` or `mldsa`. `winternitz`, `wotsc` and `lamport`
keys sign once, ever.

## More

- The top of each `crates/NAME/src/lib.rs` names the specification and commit
  that it follows, the formats, and the limits.
- `vectors/NAME.txt` has known answers as plain text, and `tests/NAME` reads them.
- `README.md` has the security notes, and `SOUNDNESS.md` what the proofs show. A
  build with cargo has no proof. To prove a program, use the skill
  pqc-rattle-dev.
