// BLAKE3 with 32-byte output: the hash, the keyed hash and key derivation.
//
// Written after the reference implementation, reference_impl.rs in
// https://github.com/BLAKE3-team/BLAKE3 at commit 3d2992d, version 1.8.9
// (CC0-1.0 OR Apache-2.0).
//
// Plain loops and fixed-size arrays only, so the file builds with both
// rustc and the Rattle Rust dialect.

const CHUNK_LEN: usize = 1024;

// Domain separation flags.
const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 2;
const PARENT: u32 = 4;
const ROOT: u32 = 8;
const KEYED_HASH: u32 = 16;
const DERIVE_KEY_CONTEXT: u32 = 32;
const DERIVE_KEY_MATERIAL: u32 = 64;

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

fn rotr(x: u32, n: u32) -> u32 {
    (x >> n) | (x << (32 - n))
}

// Mixes a column or a diagonal.
fn g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(x);
    s[d] = rotr(s[d] ^ s[a], 16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = rotr(s[b] ^ s[c], 12);
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(y);
    s[d] = rotr(s[d] ^ s[a], 8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = rotr(s[b] ^ s[c], 7);
}

// What goes into one compression. The last one of a message also takes the
// ROOT flag, so it waits until it is known to be the last.
#[derive(Clone, Copy)]
struct Input {
    cv: [u32; 8],
    block: [u32; 16],
    counter: u64,
    len: u32,
    flags: u32,
}

fn compress(x: &Input, more_flags: u32) -> [u32; 8] {
    let mut s = [0u32; 16];
    let mut i = 0;
    while i < 8 {
        s[i] = x.cv[i];
        i += 1;
    }
    s[8] = IV[0];
    s[9] = IV[1];
    s[10] = IV[2];
    s[11] = IV[3];
    s[12] = x.counter as u32;
    s[13] = (x.counter >> 32) as u32;
    s[14] = x.len;
    s[15] = x.flags | more_flags;
    let mut m = x.block;
    let mut round = 0;
    while round < 7 {
        g(&mut s, 0, 4, 8, 12, m[0], m[1]);
        g(&mut s, 1, 5, 9, 13, m[2], m[3]);
        g(&mut s, 2, 6, 10, 14, m[4], m[5]);
        g(&mut s, 3, 7, 11, 15, m[6], m[7]);
        g(&mut s, 0, 5, 10, 15, m[8], m[9]);
        g(&mut s, 1, 6, 11, 12, m[10], m[11]);
        g(&mut s, 2, 7, 8, 13, m[12], m[13]);
        g(&mut s, 3, 4, 9, 14, m[14], m[15]);
        let old = m;
        i = 0;
        while i < 16 {
            m[i] = old[PERMUTATION[i]];
            i += 1;
        }
        round += 1;
    }
    let mut out = [0u32; 8];
    i = 0;
    while i < 8 {
        out[i] = s[i] ^ s[i + 8];
        i += 1;
    }
    out
}

// The last compression of a chunk, which is at most 1024 bytes long. Only a
// message without any bytes has an empty chunk.
fn chunk(key: &[u32; 8], data: &[u8], counter: u64, flags: u32) -> Input {
    let mut x = Input { cv: *key, block: [0u32; 16], counter: counter, len: 0, flags: flags | CHUNK_START };
    let mut at = 0;
    // All the blocks but the last one.
    while data.len() - at > 64 {
        x.block = block_words(&data[at..at + 64]);
        x.len = 64;
        x.cv = compress(&x, 0);
        x.flags = flags;
        at += 64;
    }
    x.block = block_words(&data[at..data.len()]);
    x.len = (data.len() - at) as u32;
    x.flags |= CHUNK_END;
    x
}

// Up to 64 bytes as little-endian words, padded with zeros.
fn block_words(bytes: &[u8]) -> [u32; 16] {
    let mut w = [0u32; 16];
    let mut i = 0;
    while i < bytes.len() {
        w[i / 4] |= (bytes[i] as u32) << (8 * (i % 4) as u32);
        i += 1;
    }
    w
}

fn parent(key: &[u32; 8], left: &[u32; 8], right: &[u32; 8], flags: u32) -> Input {
    let mut block = [0u32; 16];
    let mut i = 0;
    while i < 8 {
        block[i] = left[i];
        block[8 + i] = right[i];
        i += 1;
    }
    Input { cv: *key, block: block, counter: 0, len: 64, flags: flags | PARENT }
}

fn run(key: &[u32; 8], data: &[u8], flags: u32) -> [u8; 32] {
    // The roots of finished subtrees, the largest first. A message of less
    // than 2^64 bytes has at most 54 of them.
    let mut stack = [[0u32; 8]; 54];
    let mut height = 0;
    let mut count = 0u64;
    let mut at = 0;
    // All the chunks but the last one.
    while data.len() - at > CHUNK_LEN {
        let mut cv = compress(&chunk(key, &data[at..at + CHUNK_LEN], count, flags), 0);
        at += CHUNK_LEN;
        count += 1;
        // Every trailing zero in the number of chunks so far finishes a
        // subtree.
        let mut left = count;
        while left & 1 == 0 {
            height -= 1;
            cv = compress(&parent(key, &stack[height], &cv, flags), 0);
            left >>= 1;
        }
        stack[height] = cv;
        height += 1;
    }
    let mut last = chunk(key, &data[at..data.len()], count, flags);
    while height > 0 {
        height -= 1;
        let cv = compress(&last, 0);
        last = parent(key, &stack[height], &cv, flags);
    }
    let words = compress(&last, ROOT);
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (words[i / 4] >> (8 * (i % 4) as u32)) as u8;
        i += 1;
    }
    out
}

fn key_words(key: &[u8; 32]) -> [u32; 8] {
    let w = block_words(key);
    let mut out = [0u32; 8];
    let mut i = 0;
    while i < 8 {
        out[i] = w[i];
        i += 1;
    }
    out
}

pub fn hash(data: &[u8]) -> [u8; 32] {
    run(&IV, data, 0)
}

pub fn keyed_hash(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    run(&key_words(key), data, KEYED_HASH)
}

/// The first half of `derive_key`, which is the same for every key with one
/// context.
pub fn context_key(context: &[u8]) -> [u8; 32] {
    run(&IV, context, DERIVE_KEY_CONTEXT)
}

/// The second half of `derive_key`.
pub fn derive_from(context_key: &[u8; 32], material: &[u8]) -> [u8; 32] {
    run(&key_words(context_key), material, DERIVE_KEY_MATERIAL)
}

/// Derives a key from secret material, under a context string that is fixed
/// in the program.
pub fn derive_key(context: &[u8], material: &[u8]) -> [u8; 32] {
    derive_from(&context_key(context), material)
}
