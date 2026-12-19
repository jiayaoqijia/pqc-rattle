// Falcon signatures, for Falcon-512 and Falcon-1024: verification here,
// signing in sign.rs and key generation in keygen.rs.
//
// Written from the Falcon specification (round 3 of the NIST process),
// with the encodings of its reference implementation. Verification needs
// only integers, and the other two compute floating-point numbers with
// integers, in fpr.rs. FIPS 206 (FN-DSA) was not final when this was
// written, and may differ in details such as the message binding.
//
// Plain loops and fixed-size arrays only, so the file builds with both
// rustc and the Rattle Rust dialect.

// raccoong uses some of it too.
pub mod fpr;
mod keygen;
mod sign;

use sha3::Sponge;

const Q: u32 = 12289;
const NMAX: usize = 1024;
pub const NONCE_LEN: usize = 40;
pub const SEED_LEN: usize = 48;

/// The degree for a header's low nibble: 9 for Falcon-512, 10 for
/// Falcon-1024.
fn degree(logn: u8) -> Option<usize> {
    if logn == 9 {
        Some(512)
    } else if logn == 10 {
        Some(1024)
    } else {
        None
    }
}

/// The bound on the squared norm of (s1, s2).
fn bound(n: usize) -> u64 {
    if n == 512 {
        34034726
    } else {
        70265242
    }
}

pub fn pk_len(n: usize) -> usize {
    1 + (14 * n) / 8
}

/// Reads n values of 14 bits, most significant bit first. Refuses a value
/// that is not below q.
fn decode_pk(n: usize, bytes: &[u8]) -> Option<[u32; NMAX]> {
    let mut h = [0u32; NMAX];
    let mut acc = 0u32;
    let mut have = 0u32;
    let mut at = 0;
    let mut i = 0;
    while i < n {
        while have < 14 {
            acc = (acc << 8) | (bytes[at] as u32);
            at += 1;
            have += 8;
        }
        let v = (acc >> (have - 14)) & 0x3fff;
        have -= 14;
        acc &= (1u32 << have) - 1;
        if v >= Q {
            return None;
        }
        h[i] = v;
        i += 1;
    }
    // 14 n is a multiple of 8 for both degrees, so no bits are left.
    Some(h)
}

/// The compressed encoding of s2: per coefficient a sign bit, the low
/// seven bits, and the rest in unary. Returns the coefficients mod q.
/// Refuses values above 2047, a negative zero, input that ends early, bytes
/// after the last coefficient, and anything but zero bits in its last byte.
fn decode_sig(n: usize, bytes: &[u8]) -> Option<[u32; NMAX]> {
    let mut s = [0u32; NMAX];
    let total = bytes.len() * 8;
    let mut pos = 0;
    let mut i = 0;
    while i < n {
        if pos + 8 > total {
            return None;
        }
        let mut head = 0u32;
        let mut b = 0;
        while b < 8 {
            head = (head << 1) | (((bytes[pos / 8] >> (7 - pos % 8) as u32) & 1) as u32);
            pos += 1;
            b += 1;
        }
        let negative = (head >> 7) == 1;
        let mut v = head & 127;
        loop {
            if pos >= total {
                return None;
            }
            let bit = (bytes[pos / 8] >> (7 - pos % 8) as u32) & 1;
            pos += 1;
            if bit == 1 {
                break;
            }
            v += 128;
            if v > 2047 {
                return None;
            }
        }
        if negative && v == 0 {
            return None;
        }
        s[i] = if negative { Q - v } else { v };
        i += 1;
    }
    if total - pos >= 8 {
        return None;
    }
    while pos < total {
        if (bytes[pos / 8] >> (7 - pos % 8) as u32) & 1 != 0 {
            return None;
        }
        pos += 1;
    }
    Some(s)
}

/// HashToPoint: n values below q from SHAKE256(nonce || msg).
fn hash_to_point(n: usize, nonce: &[u8], msg: &[u8]) -> [u32; NMAX] {
    let mut xof = Sponge::shake256();
    xof.absorb(nonce);
    xof.absorb(msg);
    let mut c = [0u32; NMAX];
    let mut i = 0;
    while i < n {
        let mut two = [0u8; 2];
        xof.squeeze(&mut two);
        let w = ((two[0] as u32) << 8) | (two[1] as u32);
        // 61445 = 5 q, the largest multiple of q below 2^16.
        if w < 61445 {
            c[i] = w % Q;
            i += 1;
        }
    }
    c
}

/// The square of the centered value of a mod q.
fn square(a: u32) -> u64 {
    let m = if a > Q / 2 { Q - a } else { a };
    (m as u64) * (m as u64)
}

/// Verifies `sig` = header || compressed s2 on `msg` with `nonce`, under
/// `pk` = header || packed h.
pub fn verify(pk: &[u8], msg: &[u8], nonce: &[u8], sig: &[u8]) -> bool {
    if pk.len() < 1 || sig.len() < 1 || nonce.len() != NONCE_LEN {
        return false;
    }
    // The public key header is 0000nnnn, the signature's is 0010nnnn.
    if (pk[0] >> 4) != 0 || (sig[0] >> 4) != 2 || (sig[0] & 15) != pk[0] {
        return false;
    }
    let n = match degree(pk[0]) {
        Some(n) => n,
        None => return false,
    };
    if pk.len() != pk_len(n) {
        return false;
    }
    let h = match decode_pk(n, &pk[1..]) {
        Some(h) => h,
        None => return false,
    };
    let s2 = match decode_sig(n, &sig[1..]) {
        Some(s) => s,
        None => return false,
    };
    let c = hash_to_point(n, nonce, msg);
    // t = s2 h in Z_q[x] / (x^n + 1), by the schoolbook method.
    let mut t = [0u32; NMAX];
    let mut i = 0;
    while i < n {
        let a = s2[i];
        let mut j = 0;
        while j < n - i {
            t[i + j] = (t[i + j] + a * h[j]) % Q;
            j += 1;
        }
        while j < n {
            t[i + j - n] = (t[i + j - n] + Q - (a * h[j]) % Q) % Q;
            j += 1;
        }
        i += 1;
    }
    // s1 = c - s2 h, and the norm of (s1, s2).
    let mut norm = 0u64;
    i = 0;
    while i < n {
        let s1 = (c[i] + Q - t[i]) % Q;
        norm += square(s1) + square(s2[i]);
        i += 1;
    }
    norm <= bound(n)
}

/// Verifies a signed message in the layout of the NIST test files:
/// length of sig (2 bytes) || nonce (40 bytes) || msg || sig.
/// Returns the range of the message inside `sm` when it verifies.
pub fn open(pk: &[u8], sm: &[u8]) -> Option<(usize, usize)> {
    if sm.len() < 2 + NONCE_LEN {
        return None;
    }
    let sig_len = ((sm[0] as usize) << 8) | (sm[1] as usize);
    if sig_len < 1 || sig_len > sm.len() - 2 - NONCE_LEN {
        return None;
    }
    let msg_end = sm.len() - sig_len;
    let nonce = &sm[2..2 + NONCE_LEN];
    let msg = &sm[2 + NONCE_LEN..msg_end];
    if verify(pk, msg, nonce, &sm[msg_end..]) {
        Some((2 + NONCE_LEN, msg_end))
    } else {
        None
    }
}

pub fn sk_len(n: usize) -> usize {
    1 + (2 * small_bits(n) + 8) * n / 8
}

/// The longest signature that `sign` makes, without the nonce.
pub fn max_sig_len(n: usize) -> usize {
    if n == 512 {
        648
    } else {
        1288
    }
}

/// Bits of a coefficient of f and g in a secret key. F has 8.
fn small_bits(n: usize) -> usize {
    if n == 512 {
        6
    } else {
        5
    }
}

/// Appends the low bits of each value, most significant bit first.
fn push_bits(out: &mut Vec<u8>, values: &[u32], bits: usize) {
    let mut acc = 0u32;
    let mut have = 0;
    let mut i = 0;
    while i < values.len() {
        acc = (acc << bits as u32) | (values[i] & ((1 << bits as u32) - 1));
        have += bits;
        while have >= 8 {
            have -= 8;
            out.push((acc >> have as u32) as u8);
        }
        i += 1;
    }
    // Every list here fills whole bytes.
}

/// Reads n signed values, and says whether none of them is the lowest
/// number that the bits can hold, which no key has.
fn read_signed(n: usize, bytes: &[u8], bits: usize) -> (Vec<i32>, bool) {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut have = 0;
    let mut at = 0;
    let mut ok = true;
    let half = 1i32 << (bits - 1) as u32;
    while out.len() < n {
        while have < bits {
            acc = (acc << 8) | bytes[at] as u32;
            at += 1;
            have += 8;
        }
        have -= bits;
        let v = (acc >> have as u32) as i32 & (2 * half - 1);
        let v = (v ^ half) - half;
        ok = ok & (v != -half);
        out.push(v);
    }
    (out, ok)
}

/// The low bits of signed values.
fn to_words(f: &[i32]) -> Vec<u32> {
    let mut r = Vec::new();
    let mut i = 0;
    while i < f.len() {
        r.push(f[i] as u32);
        i += 1;
    }
    r
}

/// Makes a key pair (pk, sk) of degree n, which is 512 or 1024, from 48
/// random bytes. NOT constant time: see keygen.rs.
pub fn keygen(n: usize, seed: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if (n != 512 && n != 1024) || seed.len() != SEED_LEN {
        return None;
    }
    let logn = if n == 512 { 9 } else { 10 };
    let bits = small_bits(n);
    let key = keygen::keygen(n, 1 << (bits - 1) as u32, seed);
    let mut pk = vec![logn];
    push_bits(&mut pk, &key.h, 14);
    let mut sk = vec![0x50 + logn];
    push_bits(&mut sk, &to_words(&key.f), bits);
    push_bits(&mut sk, &to_words(&key.g), bits);
    push_bits(&mut sk, &to_words(&key.big_f), 8);
    Some((pk, sk))
}

/// Signs `msg` with a fresh random nonce of 40 bytes and 48 more random
/// bytes. Returns header || compressed s2, as `verify` takes it. None if a
/// length is wrong or `sk` is not a secret key.
pub fn sign(sk: &[u8], msg: &[u8], nonce: &[u8], seed: &[u8]) -> Option<Vec<u8>> {
    if sk.len() < 1 || sk[0] >> 4 != 5 || nonce.len() != NONCE_LEN || seed.len() != SEED_LEN {
        return None;
    }
    let n = match degree(sk[0] & 15) {
        Some(n) => n,
        None => return None,
    };
    if sk.len() != sk_len(n) {
        return None;
    }
    let bits = small_bits(n);
    let each = n * bits / 8;
    let (f, f_ok) = read_signed(n, &sk[1..1 + each], bits);
    let (g, g_ok) = read_signed(n, &sk[1 + each..1 + 2 * each], bits);
    let (big_f, big_f_ok) = read_signed(n, &sk[1 + 2 * each..], 8);
    // f G - g F = q, so G is g F / f mod q, and it is short.
    let quotient = match keygen::divide(&g, &big_f, &f) {
        Some(x) => x,
        None => return None,
    };
    let mut big_g = vec![0i32; n];
    let mut ok = f_ok & g_ok & big_f_ok;
    let mut i = 0;
    while i < n {
        let x = quotient[i] as i32;
        big_g[i] = x - (Q as i32 & ((Q / 2) as i32 - x >> 31));
        ok = ok & (big_g[i] >= -127) & (big_g[i] <= 127);
        i += 1;
    }
    if !ok || !keygen::is_solution(&f, &g, &big_f, &big_g) {
        return None;
    }
    let c = hash_to_point(n, nonce, msg);
    let s2 = sign::sign(&f, &g, &big_f, &big_g, &c[..n], seed, bound(n), max_sig_len(n) - 1);
    let mut sig = vec![0x20 + (sk[0] & 15)];
    i = 0;
    while i < s2.len() {
        sig.push(s2[i]);
        i += 1;
    }
    Some(sig)
}
