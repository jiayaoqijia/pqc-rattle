// BLAKE2b and BLAKE2s (RFC 7693), with keys, shorter outputs, salt and
// personalization.
//
// Written from RFC 7693, and for the salt and the personalization, which the
// RFC leaves out, from section 2.8 of the BLAKE2 specification
// (https://www.blake2.net/blake2.pdf, 2013-01-29). The tree fields of the
// parameter block are fixed at sequential hashing.
//
// Plain loops and fixed-size arrays only, so the file builds with both
// rustc and the Rattle Rust dialect.

const IV_B: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];

const IV_S: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

// The message words of each round. BLAKE2b's rounds 10 and 11 use rows 0 and 1.
const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

fn rotr64(x: u64, n: u32) -> u64 {
    (x >> n) | (x << (64 - n))
}

fn rotr32(x: u32, n: u32) -> u32 {
    (x >> n) | (x << (32 - n))
}

fn mix64(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = rotr64(v[d] ^ v[a], 32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = rotr64(v[b] ^ v[c], 24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = rotr64(v[d] ^ v[a], 16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = rotr64(v[b] ^ v[c], 63);
}

fn mix32(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = rotr32(v[d] ^ v[a], 16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = rotr32(v[b] ^ v[c], 12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = rotr32(v[d] ^ v[a], 8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = rotr32(v[b] ^ v[c], 7);
}

// `count` is the number of bytes hashed, this block's included. Messages are
// far shorter than 2^64 bytes, so the top half of BLAKE2b's counter is zero.
fn compress64(h: &mut [u64; 8], block: &[u8; 128], count: u64, last: bool) {
    let mut m = [0u64; 16];
    let mut i = 0;
    while i < 16 {
        let mut w = 0u64;
        let mut j = 8;
        while j > 0 {
            j -= 1;
            w = (w << 8) | (block[8 * i + j] as u64);
        }
        m[i] = w;
        i += 1;
    }
    let mut v = [0u64; 16];
    i = 0;
    while i < 8 {
        v[i] = h[i];
        v[8 + i] = IV_B[i];
        i += 1;
    }
    v[12] ^= count;
    if last {
        v[14] = !v[14];
    }
    let mut r = 0;
    while r < 12 {
        let s = &SIGMA[r % 10];
        mix64(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        mix64(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        mix64(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        mix64(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        mix64(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        mix64(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        mix64(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        mix64(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        r += 1;
    }
    i = 0;
    while i < 8 {
        h[i] ^= v[i] ^ v[8 + i];
        i += 1;
    }
}

fn compress32(h: &mut [u32; 8], block: &[u8; 64], count: u64, last: bool) {
    let mut m = [0u32; 16];
    let mut i = 0;
    while i < 16 {
        m[i] = (block[4 * i] as u32)
            | ((block[4 * i + 1] as u32) << 8)
            | ((block[4 * i + 2] as u32) << 16)
            | ((block[4 * i + 3] as u32) << 24);
        i += 1;
    }
    let mut v = [0u32; 16];
    i = 0;
    while i < 8 {
        v[i] = h[i];
        v[8 + i] = IV_S[i];
        i += 1;
    }
    v[12] ^= count as u32;
    v[13] ^= (count >> 32) as u32;
    if last {
        v[14] = !v[14];
    }
    let mut r = 0;
    while r < 10 {
        let s = &SIGMA[r];
        mix32(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        mix32(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        mix32(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        mix32(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        mix32(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        mix32(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        mix32(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        mix32(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        r += 1;
    }
    i = 0;
    while i < 8 {
        h[i] ^= v[i] ^ v[8 + i];
        i += 1;
    }
}

/// A running BLAKE2b hash.
#[derive(Clone, Copy)]
pub struct Blake2b {
    h: [u64; 8],
    // The last block is hashed differently, so a full one waits here until
    // more data comes.
    buf: [u8; 128],
    pos: usize,
    // Bytes hashed so far, without those in `buf`.
    count: u64,
    out_len: usize,
}

impl Blake2b {
    /// BLAKE2b-512: a 64-byte digest, with no key, salt or personalization.
    pub fn new() -> Blake2b {
        Blake2b::personal(&[0u8; 16])
    }

    /// BLAKE2b-512 with a personalization, and no key or salt.
    pub fn personal(person: &[u8; 16]) -> Blake2b {
        Blake2b::start(64, 0, &[0u8; 16], person)
    }

    /// BLAKE2b with a digest of 1 to 64 bytes, a key of up to 64 bytes, and a
    /// salt and a personalization of up to 16 bytes each. An empty key is no
    /// key. A short salt or personalization is filled up with zeros. Returns
    /// None for any other length.
    pub fn with(out_len: usize, key: &[u8], salt: &[u8], person: &[u8]) -> Option<Blake2b> {
        if out_len == 0 || out_len > 64 || key.len() > 64 || salt.len() > 16 || person.len() > 16 {
            return None;
        }
        let mut s = [0u8; 16];
        let mut p = [0u8; 16];
        let mut i = 0;
        while i < salt.len() {
            s[i] = salt[i];
            i += 1;
        }
        i = 0;
        while i < person.len() {
            p[i] = person[i];
            i += 1;
        }
        let mut st = Blake2b::start(out_len, key.len(), &s, &p);
        if key.len() > 0 {
            // The key is a block of its own, before the message.
            i = 0;
            while i < key.len() {
                st.buf[i] = key[i];
                i += 1;
            }
            st.pos = 128;
        }
        Some(st)
    }

    // The parameter block, XORed into the initial state: digest length, key
    // length, fanout 1 and depth 1 in word 0, zeros for the other tree
    // fields, the salt in words 4 and 5, and the personalization in 6 and 7.
    fn start(out_len: usize, key_len: usize, salt: &[u8; 16], person: &[u8; 16]) -> Blake2b {
        let mut h = IV_B;
        h[0] ^= 0x01010000 ^ ((key_len as u64) << 8) ^ (out_len as u64);
        let mut i = 0;
        while i < 8 {
            h[4] ^= (salt[i] as u64) << (8 * i) as u32;
            h[5] ^= (salt[8 + i] as u64) << (8 * i) as u32;
            h[6] ^= (person[i] as u64) << (8 * i) as u32;
            h[7] ^= (person[8 + i] as u64) << (8 * i) as u32;
            i += 1;
        }
        Blake2b { h: h, buf: [0u8; 128], pos: 0, count: 0, out_len: out_len }
    }

    pub fn update(&mut self, data: &[u8]) {
        let mut i = 0;
        while i < data.len() {
            self.flush();
            let mut take = 128 - self.pos;
            if take > data.len() - i {
                take = data.len() - i;
            }
            self.buf[self.pos..self.pos + take].copy_from_slice(&data[i..i + take]);
            self.pos += take;
            i += take;
        }
    }

    /// Hashes a full block that waits, so that copies of this state don't each
    /// have to. Only for a state that more data will follow: the digest is
    /// wrong if the message ends here.
    pub fn flush(&mut self) {
        if self.pos == 128 {
            self.count = self.count.wrapping_add(128);
            compress64(&mut self.h, &self.buf, self.count, false);
            self.pos = 0;
        }
    }

    /// Ends the hash. The digest is in the first bytes, as many as were asked
    /// for at the start, and the rest are zero.
    pub fn finalize(&mut self) -> [u8; 64] {
        self.count = self.count.wrapping_add(self.pos as u64);
        while self.pos < 128 {
            self.buf[self.pos] = 0;
            self.pos += 1;
        }
        compress64(&mut self.h, &self.buf, self.count, true);
        let mut out = [0u8; 64];
        let mut i = 0;
        while i < self.out_len && i < 64 {
            out[i] = (self.h[i / 8] >> (8 * (i % 8)) as u32) as u8;
            i += 1;
        }
        out
    }
}

/// A running BLAKE2s hash.
#[derive(Clone, Copy)]
pub struct Blake2s {
    h: [u32; 8],
    // As in Blake2b, a full block waits here until more data comes.
    buf: [u8; 64],
    pos: usize,
    count: u64,
    out_len: usize,
}

impl Blake2s {
    /// BLAKE2s-256: a 32-byte digest, with no key, salt or personalization.
    pub fn new() -> Blake2s {
        Blake2s::personal(&[0u8; 8])
    }

    /// BLAKE2s-256 with a personalization, and no key or salt.
    pub fn personal(person: &[u8; 8]) -> Blake2s {
        Blake2s::start(32, 0, &[0u8; 8], person)
    }

    /// BLAKE2s with a digest of 1 to 32 bytes, a key of up to 32 bytes, and a
    /// salt and a personalization of up to 8 bytes each. An empty key is no
    /// key. A short salt or personalization is filled up with zeros. Returns
    /// None for any other length.
    pub fn with(out_len: usize, key: &[u8], salt: &[u8], person: &[u8]) -> Option<Blake2s> {
        if out_len == 0 || out_len > 32 || key.len() > 32 || salt.len() > 8 || person.len() > 8 {
            return None;
        }
        let mut s = [0u8; 8];
        let mut p = [0u8; 8];
        let mut i = 0;
        while i < salt.len() {
            s[i] = salt[i];
            i += 1;
        }
        i = 0;
        while i < person.len() {
            p[i] = person[i];
            i += 1;
        }
        let mut st = Blake2s::start(out_len, key.len(), &s, &p);
        if key.len() > 0 {
            i = 0;
            while i < key.len() {
                st.buf[i] = key[i];
                i += 1;
            }
            st.pos = 64;
        }
        Some(st)
    }

    // As in Blake2b, with words of half the size.
    fn start(out_len: usize, key_len: usize, salt: &[u8; 8], person: &[u8; 8]) -> Blake2s {
        let mut h = IV_S;
        h[0] ^= 0x01010000 ^ ((key_len as u32) << 8) ^ (out_len as u32);
        let mut i = 0;
        while i < 4 {
            h[4] ^= (salt[i] as u32) << (8 * i) as u32;
            h[5] ^= (salt[4 + i] as u32) << (8 * i) as u32;
            h[6] ^= (person[i] as u32) << (8 * i) as u32;
            h[7] ^= (person[4 + i] as u32) << (8 * i) as u32;
            i += 1;
        }
        Blake2s { h: h, buf: [0u8; 64], pos: 0, count: 0, out_len: out_len }
    }

    pub fn update(&mut self, data: &[u8]) {
        let mut i = 0;
        while i < data.len() {
            self.flush();
            let mut take = 64 - self.pos;
            if take > data.len() - i {
                take = data.len() - i;
            }
            self.buf[self.pos..self.pos + take].copy_from_slice(&data[i..i + take]);
            self.pos += take;
            i += take;
        }
    }

    /// Hashes a full block that waits, so that copies of this state don't each
    /// have to. Only for a state that more data will follow: the digest is
    /// wrong if the message ends here.
    pub fn flush(&mut self) {
        if self.pos == 64 {
            self.count = self.count.wrapping_add(64);
            compress32(&mut self.h, &self.buf, self.count, false);
            self.pos = 0;
        }
    }

    /// Ends the hash. The digest is in the first bytes, as many as were asked
    /// for at the start, and the rest are zero.
    pub fn finalize(&mut self) -> [u8; 32] {
        self.count = self.count.wrapping_add(self.pos as u64);
        while self.pos < 64 {
            self.buf[self.pos] = 0;
            self.pos += 1;
        }
        compress32(&mut self.h, &self.buf, self.count, true);
        let mut out = [0u8; 32];
        let mut i = 0;
        while i < self.out_len && i < 32 {
            out[i] = (self.h[i / 4] >> (8 * (i % 4)) as u32) as u8;
            i += 1;
        }
        out
    }
}

/// BLAKE2b-512 of `data`.
pub fn blake2b(data: &[u8]) -> [u8; 64] {
    let mut c = Blake2b::new();
    c.update(data);
    c.finalize()
}

/// BLAKE2s-256 of `data`.
pub fn blake2s(data: &[u8]) -> [u8; 32] {
    let mut c = Blake2s::new();
    c.update(data);
    c.finalize()
}
