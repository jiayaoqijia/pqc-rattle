// Raccoon-G-44, the lattice signature scheme that libdogecoin offers for
// Dogecoin as an experiment: key generation, signing, verification and the
// derivation of child keys.
//
// Follows src/raccoon_g of https://github.com/dogecoinfoundation/libdogecoin
// at commit bf3f9df of 2026-08-28 (MIT, in ../LICENSE-libdogecoin). Its own
// notes call it a port of src/raccoon/thrc-py in p-11/lattice-hd-wallets at
// commit 461a5ed9, not audited and not for production, and its output equal
// to that code's byte for byte. There is no standard for this scheme. It is
// not the Raccoon of NIST's call for signatures: secrets are Gaussian, and
// the public key t = A s + e is kept unrounded, so that keys can be added.
//
// The functions are derandomized: the caller supplies the 32 random bytes of
// a key and those of a signature. Signing has no rejection step.
//
// A polynomial has 256 coefficients modulo q = 2^49 + 17409, each taking 7
// bytes. A is 9 by 9, and secrets have sigma = 2^7, and masks sigma = 2^40.
// Nothing branches on a secret or uses one as an index, except for what
// gaussian.rs says about rejected candidates.
//
// Plain loops and fixed-size arrays only, so the file builds with both
// rustc and the Rattle Rust dialect.

mod gaussian;

use falcon::fpr;
use nistrng::Drbg;
use sha3::Sponge;

const N: usize = 256;
const Q: u64 = 562949953438721;
/// Rows and columns of A.
const K: usize = 9;
const TAU: usize = 23;
/// Low bits that the hints and the hash leave out, and the modulus of what
/// is left.
const NU_W: u32 = 38;
const Q_W: u64 = Q >> NU_W;
/// Low bits of t that a signature leaves out, and the same.
const NU_T: u32 = 35;
const Q_T: u64 = Q >> NU_T;
/// Squares of the standard deviations, as exponents of 2.
const LG_SECRET: u32 = 14;
const LG_MASK: u32 = 80;
/// The sum of squares of a signature must be below this binary64 number, the
/// first whose square root is above the reference's bound.
const MAX_NORM: fpr::Fpr = 0x45d4b864e4462c5e;

const A_SEED: usize = 16;
const HASH: usize = 32;
const COEFF: usize = 7;
const POLY: usize = N * COEFF;

/// Random bytes for `keygen`.
pub const SEED_LEN: usize = 32;
/// Random bytes for `sign`.
pub const RANDOM_LEN: usize = 32;
pub const CHAIN_CODE_LEN: usize = 32;
pub const PK_LEN: usize = A_SEED + K * POLY;
pub const SK_LEN: usize = PK_LEN + K * POLY;
pub const SIG_LEN: usize = HASH + K * POLY + K * N * 2;

type Poly = [u64; N];
type PolyVec = [Poly; K];

const ZERO: PolyVec = [[0; N]; K];

/// x mod q for x below 2q.
fn once(x: u64) -> u64 {
    let y = x.wrapping_sub(Q);
    y.wrapping_add(Q & (y >> 63).wrapping_neg())
}

/// a * b mod q for a and b below q.
fn mul(a: u64, b: u64) -> u64 {
    // The product as high * 2^49 + low.
    let a0 = a & 0xffffffff;
    let a1 = a >> 32;
    let b0 = b & 0xffffffff;
    let b1 = b >> 32;
    let first = a0 * b0;
    let mid = a1 * b0 + a0 * b1 + (first >> 32);
    let high = (a1 * b1 << 15) + (mid >> 17);
    let low = ((mid & 0x1ffff) << 32) | (first & 0xffffffff);
    // 2^49 is -17409, and high * 17409 is below 2^64.
    let part = high * 17409;
    let x = low + Q - (part & ((1 << 49) - 1)) + (part >> 49) * 17409;
    once(once(x))
}

/// The roots of unity for the NTT: entry i is g^bitrev(i), for an element g
/// of order 512.
fn roots() -> Poly {
    let mut r = [0u64; N];
    r[0] = 1;
    // g^(128 / n) belongs at place n.
    let mut g = 171069777926290;
    let mut n = N / 2;
    while n > 0 {
        r[n] = g;
        g = mul(g, g);
        n /= 2;
    }
    n = 2;
    while n < N {
        let mut i = 1;
        while i < n {
            r[n + i] = mul(r[n], r[i]);
            i += 1;
        }
        n *= 2;
    }
    r
}

fn ntt(f: &mut Poly, roots: &Poly) {
    let mut w = 0;
    let mut half = N / 2;
    while half > 0 {
        let mut i = 0;
        while i < N {
            w += 1;
            let z = roots[w];
            let mut j = i;
            while j < i + half {
                let x = f[j];
                let y = mul(f[j + half], z);
                f[j] = once(x + y);
                f[j + half] = once(x + Q - y);
                j += 1;
            }
            i += 2 * half;
        }
        half /= 2;
    }
}

fn inverse_ntt(f: &mut Poly, roots: &Poly) {
    let mut w = N;
    let mut half = 1;
    while half < N {
        let mut i = 0;
        while i < N {
            w -= 1;
            let z = roots[w];
            let mut j = i;
            while j < i + half {
                let x = f[j];
                let y = f[j + half];
                f[j] = once(x + y);
                f[j + half] = mul(z, once(y + Q - x));
                j += 1;
            }
            i += 2 * half;
        }
        half *= 2;
    }
    // 1 / 256
    let mut i = 0;
    while i < N {
        f[i] = mul(560750930183101, f[i]);
        i += 1;
    }
}

fn ntt_all(v: &mut PolyVec, roots: &Poly) {
    let mut i = 0;
    while i < K {
        ntt(&mut v[i], roots);
        i += 1;
    }
}

fn inverse_ntt_all(v: &mut PolyVec, roots: &Poly) {
    let mut i = 0;
    while i < K {
        inverse_ntt(&mut v[i], roots);
        i += 1;
    }
}

fn add_to(a: &mut PolyVec, b: &PolyVec) {
    let mut i = 0;
    while i < K {
        let mut j = 0;
        while j < N {
            a[i][j] = once(a[i][j] + b[i][j]);
            j += 1;
        }
        i += 1;
    }
}

/// What the hashes for a purpose start with.
fn header(tag: u8, a: u8, b: u8) -> [u8; 8] {
    [tag, a, b, 0, 0, 0, 0, 0]
}

/// The matrix A in the NTT domain, row by row.
fn expand_a(seed: &[u8]) -> Vec<Poly> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < K * K {
        let mut xof = Sponge::shake128();
        xof.absorb(&header(b'A', (i / K) as u8, (i % K) as u8));
        xof.absorb(seed);
        let mut f = [0u64; N];
        let mut n = 0;
        while n < N {
            let mut b = [0u8; COEFF];
            xof.squeeze(&mut b);
            let x = read_coeff(&b) & ((1 << 50) - 1);
            if x < Q {
                f[n] = x;
                n += 1;
            }
        }
        out.push(f);
        i += 1;
    }
    out
}

/// A * v in the NTT domain.
fn mul_a(a: &[Poly], v: &PolyVec) -> PolyVec {
    let mut r = ZERO;
    let mut i = 0;
    while i < K * K {
        let mut j = 0;
        while j < N {
            r[i / K][j] = once(r[i / K][j] + mul(a[i][j], v[i % K][j]));
            j += 1;
        }
        i += 1;
    }
    r
}

/// Gaussian polynomials. The seed of number i is the tag, i, `part` and key.
fn sample_all(tag: u8, part: u8, lg: u32, key: &[u8]) -> PolyVec {
    let mut r = ZERO;
    let mut i = 0;
    while i < K {
        let mut seed = Vec::new();
        append(&mut seed, &header(tag, i as u8, part));
        append(&mut seed, key);
        r[i] = gaussian::sample(lg, &seed, Q);
        i += 1;
    }
    r
}

fn append(a: &mut Vec<u8>, b: &[u8]) {
    let mut i = 0;
    while i < b.len() {
        a.push(b[i]);
        i += 1;
    }
}

fn read_coeff(b: &[u8]) -> u64 {
    let mut x = 0;
    let mut i = 0;
    while i < COEFF {
        x |= (b[i] as u64) << (8 * i) as u32;
        i += 1;
    }
    x
}

fn write_all(v: &PolyVec, out: &mut Vec<u8>) {
    let mut i = 0;
    while i < K * N {
        let x = v[i / N][i % N];
        let mut j = 0;
        while j < COEFF {
            out.push((x >> (8 * j) as u32) as u8);
            j += 1;
        }
        i += 1;
    }
}

/// None if a coefficient is not below q.
fn read_all(b: &[u8]) -> Option<PolyVec> {
    let mut r = ZERO;
    let mut bad = 0;
    let mut i = 0;
    while i < K * N {
        let x = read_coeff(&b[i * COEFF..(i + 1) * COEFF]);
        bad |= 1 ^ (x.wrapping_sub(Q) >> 63);
        r[i / N][i % N] = x;
        i += 1;
    }
    if bad == 0 {
        Some(r)
    } else {
        None
    }
}

fn shake(parts: &[&[u8]], out: &mut [u8]) {
    let mut xof = Sponge::shake256();
    let mut i = 0;
    while i < parts.len() {
        xof.absorb(parts[i]);
        i += 1;
    }
    xof.squeeze(out);
}

/// The key that a seed stands for: 32 bytes of NIST's test generator, whose
/// own seed is HKDF-SHA256(seed) with neither salt nor info.
fn expand_key(seed: &[u8]) -> Vec<u8> {
    let prk = sha2::hmac_sha256(&[0; 32], &[seed]);
    let first = sha2::hmac_sha256(&prk, &[&[1]]);
    let second = sha2::hmac_sha256(&prk, &[&first, &[2]]);
    let mut drbg_seed = Vec::new();
    append(&mut drbg_seed, &first);
    append(&mut drbg_seed, &second[..16]);
    Drbg::new(&drbg_seed).bytes(32)
}

/// t = A s + e and s, for s and e that come from `key`.
fn make_key(key: &[u8], a_seed: &[u8]) -> (PolyVec, PolyVec) {
    let roots = roots();
    let s = sample_all(b's', 0, LG_SECRET, key);
    let e = sample_all(b'e', 1, LG_SECRET, key);
    let mut s_ntt = s;
    ntt_all(&mut s_ntt, &roots);
    let mut t = mul_a(&expand_a(a_seed), &s_ntt);
    inverse_ntt_all(&mut t, &roots);
    add_to(&mut t, &e);
    (t, s)
}

/// A public key and a secret key, which starts with the public one, from 32
/// random bytes.
pub fn keygen(seed: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if seed.len() != SEED_LEN {
        return None;
    }
    let key = expand_key(seed);
    let mut a_seed = [0u8; A_SEED];
    shake(&[&header(b'A', 0, 0), &key], &mut a_seed);
    let (t, s) = make_key(&key, &a_seed);
    Some(write_keys(&a_seed, &t, &s))
}

fn write_keys(a_seed: &[u8], t: &PolyVec, s: &PolyVec) -> (Vec<u8>, Vec<u8>) {
    let mut pk = Vec::new();
    append(&mut pk, a_seed);
    write_all(t, &mut pk);
    let mut sk = pk.clone();
    write_all(s, &mut sk);
    (pk, sk)
}

/// The hash of the message, bound to the public key.
fn message_hash(pk: &[u8], msg: &[u8]) -> [u8; HASH] {
    let mut tr = [0u8; HASH];
    shake(&[pk], &mut tr);
    let mut mu = [0u8; HASH];
    shake(&[&tr, msg], &mut mu);
    mu
}

/// The challenge's hash from the high bits of w.
fn challenge_hash(mu: &[u8; HASH], w: &PolyVec) -> [u8; HASH] {
    let mut data = Vec::new();
    // The tag, 0, and the lengths of both parts in three bytes each.
    let len = K * POLY;
    append(&mut data, &[b'H', 0, HASH as u8, 0, 0, len as u8, (len >> 8) as u8, 0]);
    append(&mut data, mu);
    write_all(w, &mut data);
    let mut out = [0u8; HASH];
    sha3::shake256(&data, &mut out);
    out
}

/// The challenge in the NTT domain. It has 23 coefficients of 1 or -1, and
/// comes from a hash that the signature shows.
fn challenge(hash: &[u8], roots: &Poly) -> Poly {
    let mut xof = Sponge::shake256();
    xof.absorb(&header(b'c', TAU as u8, 0));
    xof.absorb(hash);
    let mut c = [0u64; N];
    let mut weight = 0;
    while weight < TAU {
        let mut b = [0u8; 2];
        xof.squeeze(&mut b);
        let x = b[0] as usize | (b[1] as usize) << 8;
        let at = (x >> 1) % N;
        if c[at] == 0 {
            c[at] = if x % 2 == 1 { 1 } else { Q - 1 };
            weight += 1;
        }
    }
    ntt(&mut c, roots);
    c
}

/// The high bits of every coefficient, rounded, modulo q_w = 2^11.
fn high_bits(v: &PolyVec) -> PolyVec {
    let mut r = ZERO;
    let mut i = 0;
    while i < K * N {
        r[i / N][i % N] = ((v[i / N][i % N] + (1 << (NU_W - 1))) >> NU_W) & (Q_W - 1);
        i += 1;
    }
    r
}

/// The high bits of A z - c t, with t rounded to its own high bits. z is in
/// the NTT domain.
fn recompute(a: &[Poly], z: &PolyVec, c: &Poly, t: &PolyVec, roots: &Poly) -> PolyVec {
    let mut high = ZERO;
    let mut i = 0;
    while i < K * N {
        let x = (t[i / N][i % N] + (1 << (NU_T - 1))) >> NU_T;
        high[i / N][i % N] = (x & (Q_T - 1)) << NU_T;
        i += 1;
    }
    ntt_all(&mut high, roots);
    let mut y = mul_a(a, z);
    i = 0;
    while i < K * N {
        let x = mul(c[i % N], high[i / N][i % N]);
        y[i / N][i % N] = once(y[i / N][i % N] + Q - x);
        i += 1;
    }
    inverse_ntt_all(&mut y, roots);
    high_bits(&y)
}

/// Signs a message with 32 random bytes, which must be new and secret for
/// each signature. Returns None for a key that is not well formed.
pub fn sign(sk: &[u8], msg: &[u8], random: &[u8]) -> Option<Vec<u8>> {
    if sk.len() != SK_LEN || random.len() != RANDOM_LEN {
        return None;
    }
    let t = match read_all(&sk[A_SEED..PK_LEN]) {
        Some(t) => t,
        None => return None,
    };
    let mut s = match read_all(&sk[PK_LEN..]) {
        Some(s) => s,
        None => return None,
    };
    let mu = message_hash(&sk[..PK_LEN], msg);
    let roots = roots();
    let a = expand_a(&sk[..A_SEED]);

    let mut r = sample_all(b'r', 0, LG_MASK, random);
    ntt_all(&mut r, &roots);
    let mut w = mul_a(&a, &r);
    inverse_ntt_all(&mut w, &roots);
    add_to(&mut w, &sample_all(b'e', 2, LG_MASK, random));
    let w = high_bits(&w);
    let hash = challenge_hash(&mu, &w);
    let c = challenge(&hash, &roots);

    // z = c s + r
    ntt_all(&mut s, &roots);
    let mut z = r;
    let mut i = 0;
    while i < K * N {
        let x = mul(c[i % N], s[i / N][i % N]);
        z[i / N][i % N] = once(z[i / N][i % N] + x);
        i += 1;
    }
    let y = recompute(&a, &z, &c, &t, &roots);
    inverse_ntt_all(&mut z, &roots);

    let mut sig = Vec::new();
    append(&mut sig, &hash);
    write_all(&z, &mut sig);
    i = 0;
    while i < K * N {
        let h = (w[i / N][i % N] + Q_W - y[i / N][i % N]) & (Q_W - 1);
        sig.push(h as u8);
        sig.push((h >> 8) as u8);
        i += 1;
    }
    Some(sig)
}

/// Adds the square of x mod m to a sum, where x stands for a number around 0.
fn add_square(sum: fpr::Fpr, x: u64, m: u64) -> fpr::Fpr {
    let v = if x > m / 2 { x as i64 - m as i64 } else { x as i64 };
    fpr::add(sum, fpr::sqr(fpr::of(v)))
}

/// Whether z and 2^38 h together are short enough.
///
/// The reference adds up the squares in binary64 arithmetic. This does the
/// same, with the rounding of each step, so that the verdicts also agree next
/// to the bound. (A C compiler may join a product and a sum into one step
/// with one rounding, as clang does for ARM. Then the reference itself can give
/// another verdict if the sum is the bound up to a factor of 1 +- 2^-40.)
fn is_short(z: &PolyVec, h: &PolyVec) -> bool {
    let mut z_norm = fpr::ZERO;
    let mut h_norm = fpr::ZERO;
    let mut i = 0;
    while i < K * N {
        z_norm = add_square(z_norm, z[i / N][i % N], Q);
        h_norm = add_square(h_norm, h[i / N][i % N], Q_W);
        i += 1;
    }
    // Numbers above 0 compare like their binary64 forms.
    fpr::add(z_norm, fpr::scale(h_norm, 2 * NU_W as i32)) < MAX_NORM
}

pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() != PK_LEN || sig.len() != SIG_LEN {
        return false;
    }
    let hint_at = HASH + K * POLY;
    let t = match read_all(&pk[A_SEED..]) {
        Some(t) => t,
        None => return false,
    };
    let z = match read_all(&sig[HASH..hint_at]) {
        Some(z) => z,
        None => return false,
    };
    let mut h = ZERO;
    let mut i = 0;
    while i < K * N {
        let x = sig[hint_at + 2 * i] as u64 | (sig[hint_at + 2 * i + 1] as u64) << 8;
        if x >= Q_W {
            return false;
        }
        h[i / N][i % N] = x;
        i += 1;
    }
    if !is_short(&z, &h) {
        return false;
    }

    let roots = roots();
    let c = challenge(&sig[..HASH], &roots);
    let mut z_ntt = z;
    ntt_all(&mut z_ntt, &roots);
    let mut w = recompute(&expand_a(&pk[..A_SEED]), &z_ntt, &c, &t, &roots);
    i = 0;
    while i < K * N {
        w[i / N][i % N] = (w[i / N][i % N] + h[i / N][i % N]) & (Q_W - 1);
        i += 1;
    }
    let hash = challenge_hash(&message_hash(pk, msg), &w);
    let mut diff = 0;
    i = 0;
    while i < HASH {
        diff |= hash[i] ^ sig[i];
        i += 1;
    }
    diff == 0
}

/// The key that child `index` adds to its parent's. `parent` is the secret
/// key for hardened children and the public key for others.
fn child_key(tag: u8, parent: &[u8], chain_code: &[u8], index: u32) -> Vec<u8> {
    let digest = sha2::sha256(parent);
    let number = [(index >> 24) as u8, (index >> 16) as u8, (index >> 8) as u8, index as u8];
    let wide = sha2::hmac_sha512(chain_code, &[&[tag], &digest, &number]);
    expand_key(&wide[..32])
}

/// Child `index` of a key pair, as a public and a secret key. From 2^31 on
/// children are hardened, as in BIP 32: they depend on the secret key. Below
/// that, whoever knows the chain code and the parent's public key can turn a
/// child's secret key into the parent's. How the next chain code comes about
/// is not part of the scheme.
pub fn derive(sk: &[u8], chain_code: &[u8], index: u32) -> Option<(Vec<u8>, Vec<u8>)> {
    if sk.len() != SK_LEN || chain_code.len() != CHAIN_CODE_LEN {
        return None;
    }
    let mut t = match read_all(&sk[A_SEED..PK_LEN]) {
        Some(t) => t,
        None => return None,
    };
    let mut s = match read_all(&sk[PK_LEN..]) {
        Some(s) => s,
        None => return None,
    };
    let key = if index >> 31 == 1 {
        child_key(b'S', sk, chain_code, index)
    } else {
        child_key(b'p', &sk[..PK_LEN], chain_code, index)
    };
    let (dt, ds) = make_key(&key, &sk[..A_SEED]);
    add_to(&mut t, &dt);
    add_to(&mut s, &ds);
    Some(write_keys(&sk[..A_SEED], &t, &s))
}

/// The public key of child `index`, from the parent's public key. None if
/// the child is hardened.
pub fn derive_pk(pk: &[u8], chain_code: &[u8], index: u32) -> Option<Vec<u8>> {
    if pk.len() != PK_LEN || chain_code.len() != CHAIN_CODE_LEN || index >> 31 == 1 {
        return None;
    }
    let mut t = match read_all(&pk[A_SEED..]) {
        Some(t) => t,
        None => return None,
    };
    let key = child_key(b'p', pk, chain_code, index);
    let (dt, _) = make_key(&key, &pk[..A_SEED]);
    add_to(&mut t, &dt);
    let mut out = Vec::new();
    append(&mut out, &pk[..A_SEED]);
    write_all(&t, &mut out);
    Some(out)
}
