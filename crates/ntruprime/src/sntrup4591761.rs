// sntrup4591761, the Streamlined NTRU Prime of 2017 ("NTRU Prime: reducing
// attack surface at low cost", version of 2017-08-16). Decred mixes coins with
// it. The ring and the sampling are those of sntrup761, but the encodings and
// the KEM around them are older.
//
// Follows the Go port companyzero/sntrup4591761 (ISC), commit 9e0f3af. The
// byte order of a key and a ciphertext is
//
//   pk = h                  1218 bytes
//   sk = f || 1/g || h      1600 bytes
//   ct = hash || rounded c  1047 bytes

use super::{append, freeze3, r3_mul, recip, round, rq_mul_small, short_from_bytes, small_decode, small_encode};
use super::{small_from_bytes, Field, Params, Poly, PMAX, SNTRUP761};

pub const PK_LEN: usize = 1218;
pub const SK_LEN: usize = 1600;
pub const CT_LEN: usize = 1047;
/// Random bytes that one polynomial takes.
pub const RAND_LEN: usize = 4 * P;

const P: usize = 761;
const SMALL: usize = 191;
/// (q - 1) / 2, which makes every coefficient positive.
const HALF: i32 = 2295;

/// Writes `len` bytes of x, the lowest first.
fn push_le(out: &mut Vec<u8>, x: u64, len: usize) {
    let mut i = 0;
    while i < len {
        out.push((x >> (8 * i) as u32) as u8);
        i += 1;
    }
}

fn read_le(bytes: &[u8], at: usize, len: usize) -> u64 {
    let mut x = 0u64;
    let mut i = 0;
    while i < len {
        x |= (bytes[at + i] as u64) << (8 * i) as u32;
        i += 1;
    }
    x
}

/// Five coefficients in eight bytes, as digits of base 6144, and the last one
/// in two bytes.
fn encode(f: &Poly) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < 152 {
        let mut x = 0u64;
        let mut j = 5;
        while j > 0 {
            j -= 1;
            x = x * 6144 + (f[5 * i + j] + HALF) as u64;
        }
        push_le(&mut out, x, 8);
        i += 1;
    }
    push_le(&mut out, (f[760] + HALF) as u64, 2);
    out
}

/// Any bytes are allowed: digits of q and more are reduced.
fn decode(fq: &Field, bytes: &[u8]) -> Poly {
    let mut f = [0i32; PMAX];
    let mut i = 0;
    while i < 152 {
        let mut x = read_le(bytes, 8 * i, 8);
        let mut j = 0;
        while j < 4 {
            f[5 * i + j] = fq.freeze((x % 6144) as i32 - HALF);
            x /= 6144;
            j += 1;
        }
        f[5 * i + 4] = fq.freeze(x as i32 - HALF);
        i += 1;
    }
    f[760] = fq.freeze(read_le(bytes, 1216, 2) as i32 - HALF);
    f
}

/// Three coefficients, which are multiples of 3, in four bytes, as digits of
/// base 1536, and the last two in three bytes.
fn encode_rounded(f: &Poly) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < 254 {
        let many = if i < 253 { 3 } else { 2 };
        let mut x = 0u64;
        let mut j = many;
        while j > 0 {
            j -= 1;
            // Division by 3, which is exact.
            x = x * 1536 + ((((f[3 * i + j] + HALF) as u32) * 10923) >> 15) as u64;
        }
        push_le(&mut out, x, many + 1);
        i += 1;
    }
    out
}

fn decode_rounded(fq: &Field, bytes: &[u8]) -> Poly {
    let mut f = [0i32; PMAX];
    let mut i = 0;
    while i < 254 {
        let many = if i < 253 { 3 } else { 2 };
        let mut x = read_le(bytes, 4 * i, many + 1);
        let mut j = 0;
        while j < many {
            let digit = if j + 1 < many { x % 1536 } else { x };
            f[3 * i + j] = fq.freeze(3 * digit as i32 - HALF);
            x /= 1536;
            j += 1;
        }
        i += 1;
    }
    f
}

/// The ciphertext of r and its key: the two halves of the hash of r confirm
/// the ciphertext and are the key.
fn seal(p: &Params, fq: &Field, h: &Poly, r: &Poly) -> (Vec<u8>, [u8; 32]) {
    let hash = sha2::sha512(&small_encode(p, r));
    let mut ct = Vec::new();
    append(&mut ct, &hash[..32]);
    append(&mut ct, &encode_rounded(&round(p, &rq_mul_small(p, fq, h, r))));
    let mut key = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        key[i] = hash[32 + i];
        i += 1;
    }
    (ct, key)
}

/// Key generation from two times `RAND_LEN` random bytes. Returns (pk, sk),
/// or None if a length is wrong or if g has no inverse mod 3, and then the
/// caller has to try again with a fresh `g_rand`.
pub fn keygen(g_rand: &[u8], f_rand: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if g_rand.len() != RAND_LEN || f_rand.len() != RAND_LEN {
        return None;
    }
    let p = SNTRUP761;
    let fq = Field::new(p.q);
    let g = small_from_bytes(&p, g_rand);
    let (ginv, ok) = recip(P, &fq, true, 1, &g);
    if !ok {
        return None;
    }
    let f = short_from_bytes(&p, f_rand);
    // 1 / (3 f), which exists since f is not 0 and R/q is a field.
    let (finv, _) = recip(P, &fq, false, fq.recip(3), &f);
    let pk = encode(&rq_mul_small(&p, &fq, &finv, &g));
    let mut sk = small_encode(&p, &f);
    append(&mut sk, &small_encode(&p, &ginv));
    append(&mut sk, &pk);
    Some((pk, sk))
}

/// Encapsulation with `RAND_LEN` random bytes. Returns the ciphertext and the
/// shared key, or None if a length is wrong.
pub fn encaps(pk: &[u8], rand: &[u8]) -> Option<(Vec<u8>, [u8; 32])> {
    if pk.len() != PK_LEN || rand.len() != RAND_LEN {
        return None;
    }
    let p = SNTRUP761;
    let fq = Field::new(p.q);
    Some(seal(&p, &fq, &decode(&fq, pk), &short_from_bytes(&p, rand)))
}

/// Decapsulation. None if a length is wrong or if the ciphertext is not one
/// that `encaps` makes. Unlike in later versions, the sender may learn this.
pub fn decaps(sk: &[u8], ct: &[u8]) -> Option<[u8; 32]> {
    if sk.len() != SK_LEN || ct.len() != CT_LEN {
        return None;
    }
    let p = SNTRUP761;
    let fq = Field::new(p.q);
    let f = small_decode(&p, sk);
    let ginv = small_decode(&p, &sk[SMALL..]);
    let h = decode(&fq, &sk[2 * SMALL..]);
    let cf = rq_mul_small(&p, &fq, &decode_rounded(&fq, &ct[32..]), &f);
    let mut e = [0i32; PMAX];
    let mut i = 0;
    while i < P {
        e[i] = freeze3(fq.freeze(3 * cf[i]));
        i += 1;
    }
    let r = r3_mul(&p, &e, &ginv);
    let mut weight = 0;
    i = 0;
    while i < P {
        weight += r[i] & 1;
        i += 1;
    }
    let (again, key) = seal(&p, &fq, &h, &r);
    let mut diff = weight ^ p.w as i32;
    i = 0;
    while i < CT_LEN {
        diff |= (ct[i] ^ again[i]) as i32;
        i += 1;
    }
    if diff == 0 {
        Some(key)
    } else {
        None
    }
}
