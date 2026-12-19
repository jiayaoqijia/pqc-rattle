// Falcon signature verification, for Falcon-512 and Falcon-1024.
//
// Written from the Falcon specification (round 3 of the NIST process),
// with the encodings of its reference implementation. Verification needs
// only integers. Signing needs floating-point Gaussian sampling and is not
// here. FIPS 206 (FN-DSA) was not final when this was written, and may
// differ in details such as the message binding.
//
// Plain loops and fixed-size arrays only, so the file builds with both
// rustc and the Rattle Rust dialect.

use sha3::Sponge;

const Q: u32 = 12289;
const NMAX: usize = 1024;
const NONCE_LEN: usize = 40;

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
/// Refuses values above 2047, a negative zero, input that ends early, and
/// anything but zero bits after the last coefficient.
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
