// The Winternitz one-time signature of Solana programs: 36 chains of 16
// positions over Keccak-256, with a target sum in place of a checksum.
//
// Ported from blueshift-gg/solana-winternitz (MIT), commit 9b6b82d, version
// 0.4, with its default hash and encoding. The scheme is Construction 3 of
// "Hash-Based Multi-Signatures for Post-Quantum Ethereum" (2025/055).
//
//   pk  = hash of the chain ends || P      50 bytes
//   sig = salt || one element per chain    1177 bytes
//
// The signer tries salts until the digits of the message hash add up to 388,
// which takes about 600,000 tries. All digits are public.
//
// A key must sign only one digest. With two signatures anyone can forge.
//
// Plain loops and fixed-size arrays only, so the file builds with both
// rustc and the Rattle Rust dialect.

use sha3::Sponge;

const CHAINS: usize = 36;
const TOP: u8 = 15;
const TARGET: u32 = 388;
const P_LEN: usize = 18;

pub const SALT_LEN: usize = 25;
pub const PK_LEN: usize = 32 + P_LEN;
pub const SIG_LEN: usize = SALT_LEN + 32 * CHAINS;

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sponge::keccak_256();
    let mut i = 0;
    while i < parts.len() {
        h.absorb(parts[i]);
        i += 1;
    }
    let mut out = [0u8; 32];
    h.squeeze(&mut out);
    out
}

fn copy32(v: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = v[i];
        i += 1;
    }
    out
}

fn append(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut i = 0;
    while i < bytes.len() {
        out.push(bytes[i]);
        i += 1;
    }
}

/// What a key's secrets come from. The bytes after the label name the
/// encoding, with 388 in little-endian order, and a tree of height 0.
fn derive(seed: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let domain = [0u8, 0x84, 0x01, 0];
    let parts: [&[u8]; 4] = [seed, b"solana-winternitz/derive", &domain, input];
    hash(&parts)
}

/// The public parameter P of a seed.
fn parameter(seed: &[u8; 32]) -> [u8; P_LEN] {
    let full = derive(seed, &[]);
    let mut p = [0u8; P_LEN];
    let mut i = 0;
    while i < P_LEN {
        p[i] = full[i];
        i += 1;
    }
    p
}

/// The secret start of a chain. The zero bytes are the number of the leaf.
fn start(seed: &[u8; 32], chain: usize) -> [u8; 32] {
    derive(seed, &[0, 0, 0, 0, chain as u8])
}

/// Walks a chain from one position to another.
fn walk(p: &[u8], chain: usize, from: u8, to: u8, x: &[u8; 32]) -> [u8; 32] {
    let mut v = *x;
    let mut k = from;
    while k < to {
        k += 1;
        let tweak = [0u8, 0, 0, 0, 0, chain as u8, k];
        let parts: [&[u8]; 3] = [p, &tweak, &v];
        v = hash(&parts);
    }
    v
}

/// The hash of all chain ends.
fn leaf(p: &[u8], ends: &[u8]) -> [u8; 32] {
    let tweak = [1u8, 0, 0, 0, 0, 0];
    let parts: [&[u8]; 3] = [p, &tweak, ends];
    hash(&parts)
}

/// The digits of the salted digest, or None if they don't add up to 388.
fn digits(p: &[u8], salt: &[u8], digest: &[u8; 32]) -> Option<[u8; CHAINS]> {
    let tweak = [2u8, 0, 0, 0, 0, 0x84, 0x01];
    let parts: [&[u8]; 4] = [salt, p, &tweak, digest];
    let h = hash(&parts);
    let mut out = [0u8; CHAINS];
    let mut sum = 0u32;
    let mut i = 0;
    while i < CHAINS {
        out[i] = (h[i / 2] >> (4 * (i % 2)) as u32) & 15;
        sum += out[i] as u32;
        i += 1;
    }
    if sum == TARGET {
        Some(out)
    } else {
        None
    }
}

/// The public key of a secret seed.
pub fn public_key(seed: &[u8; 32]) -> Vec<u8> {
    let p = parameter(seed);
    let mut ends = Vec::new();
    let mut i = 0;
    while i < CHAINS {
        append(&mut ends, &walk(&p, i, 0, TOP, &start(seed, i)));
        i += 1;
    }
    let mut pk = Vec::new();
    append(&mut pk, &leaf(&p, &ends));
    append(&mut pk, &p);
    pk
}

/// Looks for a salt that `sign` accepts, from `SALT_LEN` random bytes on,
/// whose first four it replaces with a counter. None if a length is wrong, or
/// if 2^25 tries find nothing, which has a chance of about e^-50.
pub fn find_salt(pk: &[u8], digest: &[u8; 32], random: &[u8]) -> Option<Vec<u8>> {
    if pk.len() != PK_LEN || random.len() != SALT_LEN {
        return None;
    }
    let mut salt = Vec::new();
    append(&mut salt, random);
    let mut n = 0u32;
    while n < 1 << 25 {
        salt[0] = n as u8;
        salt[1] = (n >> 8) as u8;
        salt[2] = (n >> 16) as u8;
        salt[3] = (n >> 24) as u8;
        if digits(&pk[32..], &salt, digest).is_some() {
            return Some(salt);
        }
        n += 1;
    }
    None
}

/// Signs a digest with a salt from `find_salt`. The caller must use each seed
/// for one digest only. None if the salt does not fit the digest.
pub fn sign(seed: &[u8; 32], digest: &[u8; 32], salt: &[u8]) -> Option<Vec<u8>> {
    if salt.len() != SALT_LEN {
        return None;
    }
    let p = parameter(seed);
    let x = digits(&p, salt, digest)?;
    let mut sig = Vec::new();
    append(&mut sig, salt);
    let mut i = 0;
    while i < CHAINS {
        append(&mut sig, &walk(&p, i, 0, x[i], &start(seed, i)));
        i += 1;
    }
    Some(sig)
}

pub fn verify(pk: &[u8], digest: &[u8; 32], sig: &[u8]) -> bool {
    if pk.len() != PK_LEN || sig.len() != SIG_LEN {
        return false;
    }
    let p = &pk[32..];
    let x = match digits(p, &sig[..SALT_LEN], digest) {
        Some(x) => x,
        None => return false,
    };
    let mut ends = Vec::new();
    let mut i = 0;
    while i < CHAINS {
        let at = SALT_LEN + 32 * i;
        append(&mut ends, &walk(p, i, x[i], TOP, &copy32(&sig[at..at + 32])));
        i += 1;
    }
    let root = leaf(p, &ends);
    let mut diff = 0u8;
    i = 0;
    while i < 32 {
        diff |= root[i] ^ pk[i];
        i += 1;
    }
    diff == 0
}
