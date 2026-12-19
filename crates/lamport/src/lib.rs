// Lamport one-time signatures with SHA-256, in the format of a vault
// prototype on Stacks.
//
// Written from the description in its repository, Appendix A of
// mainnet/Lamport-format-appendix.md; see ../../../THIRD_PARTY.md. A key has
// two secrets for each of the 256 bits of a digest:
//
//   K         = HMAC(master, path)
//   X[i, b]   = HMAC(K, 0x6c || i || b)
//   P[i, b]   = SHA-256(X[i, b])
//   key       = SHA-256 chained over all P[i, 0] || P[i, 1]
//   signature = X[i, bit i] for all i, then P[i, other bit] for all i
//
// A key must sign only one digest. A second one reveals more secrets, and
// with them anyone can sign a mix of the two.
//
// Plain loops and fixed-size arrays only, so the file builds with both
// rustc and the Rattle Rust dialect.

use sha2::{hmac_sha256, sha256};

pub const SIG_LEN: usize = 512 * 32;

/// The seed K of one key, from the master secret and the key's path.
pub fn derive(master: &[u8; 32], path: &[u8]) -> [u8; 32] {
    let parts: [&[u8]; 1] = [path];
    hmac_sha256(master, &parts)
}

fn secret(k: &[u8; 32], i: usize, b: usize) -> [u8; 32] {
    let label = [0x6c, i as u8, b as u8];
    let parts: [&[u8]; 1] = [&label];
    hmac_sha256(k, &parts)
}

/// One step of the chain that commits to all public hashes.
fn fold(a: &[u8; 32], p0: &[u8], p1: &[u8]) -> [u8; 32] {
    let mut h = sha2::Sha256::new();
    h.update(a);
    h.update(p0);
    h.update(p1);
    h.finalize()
}

/// Bit i of the digest, from the highest bit of its first byte.
fn bit(digest: &[u8; 32], i: usize) -> u8 {
    (digest[i / 8] >> (7 - i % 8) as u32) & 1
}

/// The public key that belongs to the seed K.
pub fn public_key(k: &[u8; 32]) -> [u8; 32] {
    let mut a = [0u8; 32];
    let mut i = 0;
    while i < 256 {
        a = fold(&a, &sha256(&secret(k, i, 0)), &sha256(&secret(k, i, 1)));
        i += 1;
    }
    a
}

/// Signs a digest. The caller must use each seed K for one digest only.
pub fn sign(k: &[u8; 32], digest: &[u8; 32]) -> Vec<u8> {
    let mut shown = Vec::new();
    let mut hashes = Vec::new();
    let mut i = 0;
    while i < 256 {
        let x0 = secret(k, i, 0);
        let x1 = secret(k, i, 1);
        // 0xff if the bit is 1. The digest is public, but this costs nothing.
        let mask = 0u8.wrapping_sub(bit(digest, i));
        let mut mine = [0u8; 32];
        let mut other = [0u8; 32];
        let mut j = 0;
        while j < 32 {
            let swap = mask & (x0[j] ^ x1[j]);
            mine[j] = x0[j] ^ swap;
            other[j] = x1[j] ^ swap;
            j += 1;
        }
        append(&mut shown, &mine);
        append(&mut hashes, &sha256(&other));
        i += 1;
    }
    append(&mut shown, &hashes);
    shown
}

fn append(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut i = 0;
    while i < bytes.len() {
        out.push(bytes[i]);
        i += 1;
    }
}

pub fn verify(key: &[u8; 32], digest: &[u8; 32], sig: &[u8]) -> bool {
    if sig.len() != SIG_LEN {
        return false;
    }
    let mut a = [0u8; 32];
    let mut i = 0;
    while i < 256 {
        let mine = sha256(&sig[32 * i..32 * i + 32]);
        let other = &sig[32 * (256 + i)..32 * (256 + i) + 32];
        a = if bit(digest, i) == 0 { fold(&a, &mine, other) } else { fold(&a, other, &mine) };
        i += 1;
    }
    let mut diff = 0u8;
    i = 0;
    while i < 32 {
        diff |= a[i] ^ key[i];
        i += 1;
    }
    diff == 0
}
