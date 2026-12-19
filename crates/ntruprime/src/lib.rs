// NTRU Prime, as submitted to round 3 of the NIST process: the KEMs
// Streamlined NTRU Prime (sntrup) and NTRU LPRime (ntrulpr) at all six
// sizes. sntrup761 is the one that OpenSSH uses. The older sntrup4591761 is in
// sntrup4591761.rs.
//
// Written from the specification "NTRU Prime: round 3" (2020), following
// the structure of its reference implementation (public domain). The
// functions are derandomized: the caller supplies the random bytes.
//
// Both schemes work in R/q = (Z/q)[x] / (x^p - x - 1), which is a field.
// Elements of Z/q are kept as i32 in -(q-1)/2 ..= (q-1)/2, and small
// polynomials as i32 in -1 ..= 1.
//
// Plain loops and fixed-size arrays only, so the file builds with both
// rustc and the Rattle Rust dialect.

pub mod sntrup4591761;

use aes::Aes;
use sha2::Sha512;
use sort::sort_u32;

const PMAX: usize = 1277;
const HASH: usize = 32;

type Poly = [i32; PMAX];

#[derive(Clone, Copy)]
pub struct Params {
    p: usize,
    q: i32,
    w: usize,
    /// NTRU LPRime if true, Streamlined NTRU Prime if false.
    lpr: bool,
    tau0: i32,
    tau1: i32,
    tau2: i32,
    tau3: i32,
}

const fn streamlined(p: usize, q: i32, w: usize) -> Params {
    Params { p: p, q: q, w: w, lpr: false, tau0: 0, tau1: 0, tau2: 0, tau3: 0 }
}

pub const SNTRUP653: Params = streamlined(653, 4621, 288);
pub const SNTRUP761: Params = streamlined(761, 4591, 286);
pub const SNTRUP857: Params = streamlined(857, 5167, 322);
pub const SNTRUP953: Params = streamlined(953, 6343, 396);
pub const SNTRUP1013: Params = streamlined(1013, 7177, 448);
pub const SNTRUP1277: Params = streamlined(1277, 7879, 492);

pub const NTRULPR653: Params =
    Params { p: 653, q: 4621, w: 252, lpr: true, tau0: 2175, tau1: 113, tau2: 2031, tau3: 290 };
pub const NTRULPR761: Params =
    Params { p: 761, q: 4591, w: 250, lpr: true, tau0: 2156, tau1: 114, tau2: 2007, tau3: 287 };
pub const NTRULPR857: Params =
    Params { p: 857, q: 5167, w: 281, lpr: true, tau0: 2433, tau1: 101, tau2: 2265, tau3: 324 };
pub const NTRULPR953: Params =
    Params { p: 953, q: 6343, w: 345, lpr: true, tau0: 2997, tau1: 82, tau2: 2798, tau3: 400 };
pub const NTRULPR1013: Params =
    Params { p: 1013, q: 7177, w: 392, lpr: true, tau0: 3367, tau1: 73, tau2: 3143, tau3: 449 };
pub const NTRULPR1277: Params =
    Params { p: 1277, q: 7879, w: 429, lpr: true, tau0: 3724, tau1: 66, tau2: 3469, tau3: 496 };

impl Params {
    pub fn is_lpr(&self) -> bool {
        self.lpr
    }

    /// Random bytes that one short or small polynomial takes.
    pub fn poly_rand_len(&self) -> usize {
        4 * self.p
    }

    fn small_len(&self) -> usize {
        (self.p + 3) / 4
    }

    /// Bytes of the KEM's message: an encoded short polynomial, or 256 bits.
    fn input_len(&self) -> usize {
        if self.lpr {
            32
        } else {
            self.small_len()
        }
    }

    /// Random bytes that encapsulation takes.
    pub fn encaps_rand_len(&self) -> usize {
        if self.lpr {
            32
        } else {
            4 * self.p
        }
    }

    fn rounded_len(&self) -> usize {
        encoded_len(((self.q + 2) / 3) as u32, self.p)
    }

    pub fn pk_len(&self) -> usize {
        if self.lpr {
            32 + self.rounded_len()
        } else {
            encoded_len(self.q as u32, self.p)
        }
    }

    fn inner_sk_len(&self) -> usize {
        if self.lpr {
            self.small_len()
        } else {
            2 * self.small_len()
        }
    }

    pub fn sk_len(&self) -> usize {
        self.inner_sk_len() + self.pk_len() + self.input_len() + HASH
    }

    fn inner_ct_len(&self) -> usize {
        if self.lpr {
            self.rounded_len() + 128
        } else {
            self.rounded_len()
        }
    }

    pub fn ct_len(&self) -> usize {
        self.inner_ct_len() + HASH
    }
}

// ---- Arithmetic mod q and mod 3 ----

/// Reduction mod q to the centered range, for |x| < 8192 q.
#[derive(Clone, Copy)]
struct Field {
    q: i32,
    inv: i64,
}

impl Field {
    fn new(q: i32) -> Field {
        Field { q: q, inv: (1i64 << 40) / q as i64 }
    }

    fn freeze(&self, x: i32) -> i32 {
        let half = (self.q - 1) / 2;
        let z = x + half + 8192 * self.q;
        let t = ((z as i64 * self.inv) >> 40) as i32;
        // t is the quotient or one less, so r is below 2q.
        let r = z - t * self.q - self.q;
        r + ((r >> 31) & self.q) - half
    }

    /// The inverse of a, which is not 0, as a^(q - 2).
    fn recip(&self, a: i32) -> i32 {
        let mut out = 1;
        let mut base = a;
        let mut e = self.q - 2;
        while e > 0 {
            if e & 1 == 1 {
                out = self.freeze(out * base);
            }
            base = self.freeze(base * base);
            e >>= 1;
        }
        out
    }
}

/// x mod 3 in -1 ..= 1, for |x| < 24576.
fn freeze3(x: i32) -> i32 {
    let z = (x + 1 + 24576) as u32;
    let t = (z * 43691) >> 17;
    (z - 3 * t) as i32 - 1
}

/// All ones if x is not 0, for x >= 0.
fn nonzero_mask(x: i32) -> i32 {
    -x >> 31
}

/// Reduces a product of degree 2p - 2 by x^p = x + 1.
fn fold(p: usize, prod: &mut [i32; 2 * PMAX]) {
    let mut i = 2 * p - 2;
    while i >= p {
        let c = prod[i];
        prod[i - p] += c;
        prod[i - p + 1] += c;
        i -= 1;
    }
}

/// f g, where g is small.
fn mul_wide(p: usize, f: &Poly, g: &Poly) -> [i32; 2 * PMAX] {
    let mut prod = [0i32; 2 * PMAX];
    let mut i = 0;
    while i < p {
        let c = g[i];
        let row = &mut prod[i..i + p];
        let mut j = 0;
        while j < p {
            row[j] += c * f[j];
            j += 1;
        }
        i += 1;
    }
    fold(p, &mut prod);
    prod
}

fn rq_mul_small(p: &Params, fq: &Field, f: &Poly, g: &Poly) -> Poly {
    let prod = mul_wide(p.p, f, g);
    let mut h = [0i32; PMAX];
    let mut i = 0;
    while i < p.p {
        h[i] = fq.freeze(prod[i]);
        i += 1;
    }
    h
}

fn r3_mul(p: &Params, f: &Poly, g: &Poly) -> Poly {
    let prod = mul_wide(p.p, f, g);
    let mut h = [0i32; PMAX];
    let mut i = 0;
    while i < p.p {
        h[i] = freeze3(prod[i]);
        i += 1;
    }
    h
}

/// The constant-time inversion of Bernstein and Yang (2019), shared by
/// the rings mod 3 and mod q. `start` is the constant that the inverse is
/// multiplied with. Returns the result and whether `a` is invertible.
fn recip(p: usize, fq: &Field, mod3: bool, start: i32, a: &Poly) -> (Poly, bool) {
    let mut f = [0i32; PMAX + 1];
    let mut g = [0i32; PMAX + 1];
    let mut v = [0i32; PMAX + 1];
    let mut r = [0i32; PMAX + 1];
    r[0] = start;
    f[0] = 1;
    f[p - 1] = -1;
    f[p] = -1;
    let mut i = 0;
    while i < p {
        g[p - 1 - i] = a[i];
        i += 1;
    }
    let mut delta = 1i32;
    let mut step = 0;
    while step < 2 * p - 1 {
        i = p;
        while i > 0 {
            v[i] = v[i - 1];
            i -= 1;
        }
        v[0] = 0;
        // Swap when delta > 0 and g(0) is not 0.
        let g0 = g[0];
        let swap = (-delta >> 31) & ((g0 | -g0) >> 31);
        delta ^= swap & (delta ^ -delta);
        delta += 1;
        i = 0;
        while i < p + 1 {
            let t = swap & (f[i] ^ g[i]);
            f[i] ^= t;
            g[i] ^= t;
            let u = swap & (v[i] ^ r[i]);
            v[i] ^= u;
            r[i] ^= u;
            i += 1;
        }
        let a0 = f[0];
        let b0 = g[0];
        i = 0;
        if mod3 {
            while i < p + 1 {
                g[i] = freeze3(a0 * g[i] - b0 * f[i]);
                r[i] = freeze3(a0 * r[i] - b0 * v[i]);
                i += 1;
            }
        } else {
            while i < p + 1 {
                g[i] = fq.freeze(a0 * g[i] - b0 * f[i]);
                r[i] = fq.freeze(a0 * r[i] - b0 * v[i]);
                i += 1;
            }
        }
        i = 0;
        while i < p {
            g[i] = g[i + 1];
            i += 1;
        }
        g[p] = 0;
        step += 1;
    }
    let mut out = [0i32; PMAX];
    let scale = if mod3 { f[0] } else { fq.recip(f[0]) };
    i = 0;
    while i < p {
        let c = scale * v[p - 1 - i];
        out[i] = if mod3 { c } else { fq.freeze(c) };
        i += 1;
    }
    (out, delta == 0)
}

/// Rounds every coefficient to the nearest multiple of 3.
fn round(p: &Params, a: &Poly) -> Poly {
    let mut out = [0i32; PMAX];
    let mut i = 0;
    while i < p.p {
        out[i] = a[i] - freeze3(a[i]);
        i += 1;
    }
    out
}

// ---- Sampling ----

fn word(bytes: &[u8], i: usize) -> u32 {
    (bytes[4 * i] as u32)
        | ((bytes[4 * i + 1] as u32) << 8)
        | ((bytes[4 * i + 2] as u32) << 16)
        | ((bytes[4 * i + 3] as u32) << 24)
}

/// A polynomial of weight w from 4p uniform bytes.
fn short_from_bytes(p: &Params, rand: &[u8]) -> Poly {
    let mut l = [0u32; PMAX];
    let mut i = 0;
    while i < p.p {
        let x = word(rand, i);
        // The low bits are 0 or 2 for a nonzero coefficient and 1 for 0.
        l[i] = if i < p.w { x & 0xfffffffe } else { (x & 0xfffffffc) | 1 };
        i += 1;
    }
    sort_u32(&mut l[..p.p]);
    let mut out = [0i32; PMAX];
    i = 0;
    while i < p.p {
        out[i] = (l[i] & 3) as i32 - 1;
        i += 1;
    }
    out
}

/// A uniform small polynomial from 4p uniform bytes.
fn small_from_bytes(p: &Params, rand: &[u8]) -> Poly {
    let mut out = [0i32; PMAX];
    let mut i = 0;
    while i < p.p {
        out[i] = (((word(rand, i) & 0x3fffffff) * 3) >> 30) as i32 - 1;
        i += 1;
    }
    out
}

/// 4p bytes from a 32-byte key.
fn expand(p: &Params, key: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 4 * p.p];
    Aes::new(key).ctr(&mut out);
    out
}

/// NTRU LPRime's public polynomial G.
fn generator(p: &Params, seed: &[u8]) -> Poly {
    let bytes = expand(p, seed);
    let mut g = [0i32; PMAX];
    let mut i = 0;
    while i < p.p {
        g[i] = (word(&bytes, i) % p.q as u32) as i32 - (p.q - 1) / 2;
        i += 1;
    }
    g
}

// ---- Encodings ----

/// Encodes r[i] in 0 .. m[i] as bytes, by joining neighbours until one
/// value is left. Every m[i] is below 2^14.
fn encode(out: &mut Vec<u8>, r: &[u32], m: &[u32]) {
    let n = r.len();
    if n == 1 {
        let mut x = r[0];
        let mut left = m[0];
        while left > 1 {
            out.push(x as u8);
            x >>= 8;
            left = (left + 255) >> 8;
        }
        return;
    }
    let mut r2 = Vec::new();
    let mut m2 = Vec::new();
    let mut i = 0;
    while i + 1 < n {
        let mut x = r[i] + r[i + 1] * m[i];
        let mut left = m[i] * m[i + 1];
        while left >= 16384 {
            out.push(x as u8);
            x >>= 8;
            left = (left + 255) >> 8;
        }
        r2.push(x);
        m2.push(left);
        i += 2;
    }
    if i < n {
        r2.push(r[i]);
        m2.push(m[i]);
    }
    encode(out, &r2, &m2);
}

/// The inverse of `encode`. Any bytes decode to values in 0 .. m[i].
fn decode(bytes: &[u8], m: &[u32]) -> Vec<u32> {
    let n = m.len();
    let mut out = Vec::new();
    if n == 1 {
        let mut x = 0u32;
        let mut i = 0;
        let mut left = m[0];
        while left > 1 {
            x |= (bytes[i] as u32) << (8 * i) as u32;
            i += 1;
            left = (left + 255) >> 8;
        }
        out.push(x % m[0]);
        return out;
    }
    // The low bytes of each pair, how many there are as a power of two,
    // and the range of what is left.
    let mut low = Vec::new();
    let mut scale = Vec::new();
    let mut m2 = Vec::new();
    let mut at = 0;
    let mut i = 0;
    while i + 1 < n {
        let mut left = m[i] * m[i + 1];
        let mut x = 0u32;
        let mut t = 1u32;
        while left >= 16384 {
            x += (bytes[at] as u32) * t;
            at += 1;
            t *= 256;
            left = (left + 255) >> 8;
        }
        low.push(x);
        scale.push(t);
        m2.push(left);
        i += 2;
    }
    if i < n {
        m2.push(m[i]);
    }
    let r2 = decode(&bytes[at..], &m2);
    i = 0;
    while i + 1 < n {
        let x = low[i / 2] + scale[i / 2] * r2[i / 2];
        out.push(x % m[i]);
        out.push((x / m[i]) % m[i + 1]);
        i += 2;
    }
    if i < n {
        out.push(r2[i / 2]);
    }
    out
}

/// The length of n encoded values below m.
fn encoded_len(m: u32, n: usize) -> usize {
    let mut ms = vec![m; n];
    let mut len = 0;
    while ms.len() > 1 {
        let mut next = Vec::new();
        let mut i = 0;
        while i + 1 < ms.len() {
            let mut left = ms[i] * ms[i + 1];
            while left >= 16384 {
                len += 1;
                left = (left + 255) >> 8;
            }
            next.push(left);
            i += 2;
        }
        if i < ms.len() {
            next.push(ms[i]);
        }
        ms = next;
    }
    let mut left = ms[0];
    while left > 1 {
        len += 1;
        left = (left + 255) >> 8;
    }
    len
}

fn small_encode(p: &Params, f: &Poly) -> Vec<u8> {
    let mut out = vec![0u8; p.small_len()];
    let mut i = 0;
    while i < p.p {
        out[i / 4] |= ((f[i] + 1) as u8) << (2 * (i % 4)) as u32;
        i += 1;
    }
    out
}

fn small_decode(p: &Params, bytes: &[u8]) -> Poly {
    let mut f = [0i32; PMAX];
    let mut i = 0;
    while i < p.p {
        f[i] = ((bytes[i / 4] >> (2 * (i % 4)) as u32) & 3) as i32 - 1;
        i += 1;
    }
    f
}

fn rq_encode(p: &Params, f: &Poly) -> Vec<u8> {
    let mut r = Vec::new();
    let mut i = 0;
    while i < p.p {
        r.push((f[i] + (p.q - 1) / 2) as u32);
        i += 1;
    }
    let mut out = Vec::new();
    encode(&mut out, &r, &vec![p.q as u32; p.p]);
    out
}

fn rq_decode(p: &Params, bytes: &[u8]) -> Poly {
    let r = decode(bytes, &vec![p.q as u32; p.p]);
    let mut f = [0i32; PMAX];
    let mut i = 0;
    while i < p.p {
        f[i] = r[i] as i32 - (p.q - 1) / 2;
        i += 1;
    }
    f
}

/// Encodes a polynomial whose coefficients are multiples of 3.
fn rounded_encode(p: &Params, out: &mut Vec<u8>, f: &Poly) {
    let mut r = Vec::new();
    let mut i = 0;
    while i < p.p {
        // Division by 3, which is exact since 3 divides (q - 1) / 2.
        r.push((((f[i] + (p.q - 1) / 2) as u32) * 10923) >> 15);
        i += 1;
    }
    encode(out, &r, &vec![((p.q + 2) / 3) as u32; p.p]);
}

fn rounded_decode(p: &Params, bytes: &[u8]) -> Poly {
    let r = decode(bytes, &vec![((p.q + 2) / 3) as u32; p.p]);
    let mut f = [0i32; PMAX];
    let mut i = 0;
    while i < p.p {
        f[i] = 3 * r[i] as i32 - (p.q - 1) / 2;
        i += 1;
    }
    f
}

// ---- The two public-key encryption schemes ----

fn append(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut i = 0;
    while i < bytes.len() {
        out.push(bytes[i]);
        i += 1;
    }
}

/// The first half of SHA-512(b || x || y).
fn hash(b: u8, x: &[u8], y: &[u8]) -> [u8; HASH] {
    let mut h = Sha512::new();
    h.update(&[b]);
    h.update(x);
    h.update(y);
    let full = h.finalize();
    let mut out = [0u8; HASH];
    let mut i = 0;
    while i < HASH {
        out[i] = full[i];
        i += 1;
    }
    out
}

/// Encrypts an encoded message. Returns the inner ciphertext.
fn encrypt(p: &Params, fq: &Field, msg: &[u8], pk: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if !p.lpr {
        let r = small_decode(p, msg);
        let h = rq_decode(p, pk);
        rounded_encode(p, &mut out, &round(p, &rq_mul_small(p, fq, &h, &r)));
        return out;
    }
    let g = generator(p, &pk[..32]);
    let a = rounded_decode(p, &pk[32..]);
    let b = short_from_bytes(p, &expand(p, &hash(5, msg, &[])));
    rounded_encode(p, &mut out, &round(p, &rq_mul_small(p, fq, &g, &b)));
    let ba = rq_mul_small(p, fq, &a, &b);
    let mut top = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        let bit = ((msg[i / 8] >> (i % 8) as u32) & 1) as i32;
        let c = fq.freeze(ba[i] + bit * ((p.q - 1) / 2));
        top[i] = ((p.tau1 * (c + p.tau0) + 16384) >> 15) as u8;
        i += 1;
    }
    i = 0;
    while i < 128 {
        out.push(top[2 * i] + (top[2 * i + 1] << 4));
        i += 1;
    }
    out
}

/// Decrypts an inner ciphertext to an encoded message.
fn decrypt(p: &Params, fq: &Field, ct: &[u8], sk: &[u8]) -> Vec<u8> {
    if !p.lpr {
        let f = small_decode(p, sk);
        let ginv = small_decode(p, &sk[p.small_len()..]);
        let c = rounded_decode(p, ct);
        let cf = rq_mul_small(p, fq, &c, &f);
        let mut e = [0i32; PMAX];
        let mut i = 0;
        while i < p.p {
            e[i] = freeze3(fq.freeze(3 * cf[i]));
            i += 1;
        }
        let ev = r3_mul(p, &e, &ginv);
        // A result of another weight is replaced by a fixed one.
        let mut weight = 0;
        i = 0;
        while i < p.p {
            weight += ev[i] & 1;
            i += 1;
        }
        let d = weight - p.w as i32;
        let bad = (d | -d) >> 31;
        let mut r = [0i32; PMAX];
        i = 0;
        while i < p.p {
            let fixed = if i < p.w { 1 } else { 0 };
            r[i] = (ev[i] & !bad) | (fixed & bad);
            i += 1;
        }
        return small_encode(p, &r);
    }
    let a = small_decode(p, sk);
    let b = rounded_decode(p, ct);
    let ab = rq_mul_small(p, fq, &b, &a);
    let tops = &ct[p.rounded_len()..];
    let mut out = vec![0u8; 32];
    let mut i = 0;
    while i < 256 {
        let t = ((tops[i / 2] >> (4 * (i % 2)) as u32) & 15) as i32;
        let right = fq.freeze(p.tau3 * t - p.tau2);
        let x = fq.freeze(right - ab[i] + 4 * p.w as i32 + 1);
        out[i / 8] |= (((x >> 31) & 1) as u8) << (i % 8) as u32;
        i += 1;
    }
    out
}

// ---- The KEM ----

/// Encrypts `msg` and appends the confirmation hash.
fn hide(p: &Params, fq: &Field, msg: &[u8], pk: &[u8], pk_hash: &[u8]) -> Vec<u8> {
    let mut ct = encrypt(p, fq, msg, pk);
    let confirm = if p.lpr { hash(2, msg, pk_hash) } else { hash(2, &hash(3, msg, &[]), pk_hash) };
    append(&mut ct, &confirm);
    ct
}

fn session(p: &Params, b: u8, msg: &[u8], ct: &[u8]) -> [u8; HASH] {
    if p.lpr {
        hash(b, msg, ct)
    } else {
        hash(b, &hash(3, msg, &[]), ct)
    }
}

/// Appends what decapsulation needs next to the inner secret key.
fn finish_sk(sk: &mut Vec<u8>, pk: &[u8], rho: &[u8]) {
    append(sk, pk);
    append(sk, rho);
    append(sk, &hash(4, pk, &[]));
}

/// Streamlined NTRU Prime key generation. `g_rand` and `f_rand` are 4p
/// uniform bytes each, and `rho` is as long as an encoded small
/// polynomial. Returns (pk, sk), or None if g has no inverse mod 3, and
/// then the caller has to try again with a fresh `g_rand`.
pub fn sntrup_keygen(p: &Params, g_rand: &[u8], f_rand: &[u8], rho: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if p.lpr || g_rand.len() != 4 * p.p || f_rand.len() != 4 * p.p || rho.len() != p.input_len() {
        return None;
    }
    let fq = Field::new(p.q);
    let g = small_from_bytes(p, g_rand);
    let (ginv, ok) = recip(p.p, &fq, true, 1, &g);
    if !ok {
        return None;
    }
    let f = short_from_bytes(p, f_rand);
    // 1 / (3 f), which exists since f is not 0 and R/q is a field.
    let (finv, _) = recip(p.p, &fq, false, fq.recip(3), &f);
    let pk = rq_encode(p, &rq_mul_small(p, &fq, &finv, &g));
    let mut sk = small_encode(p, &f);
    append(&mut sk, &small_encode(p, &ginv));
    finish_sk(&mut sk, &pk, rho);
    Some((pk, sk))
}

/// NTRU LPRime key generation, from a 32-byte public seed, 4p uniform
/// bytes and 32 more. Returns (pk, sk).
pub fn ntrulpr_keygen(p: &Params, seed: &[u8], a_rand: &[u8], rho: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if !p.lpr || seed.len() != 32 || a_rand.len() != 4 * p.p || rho.len() != 32 {
        return None;
    }
    let fq = Field::new(p.q);
    let g = generator(p, seed);
    let a = short_from_bytes(p, a_rand);
    let mut pk = Vec::new();
    append(&mut pk, seed);
    rounded_encode(p, &mut pk, &round(p, &rq_mul_small(p, &fq, &g, &a)));
    let mut sk = small_encode(p, &a);
    finish_sk(&mut sk, &pk, rho);
    Some((pk, sk))
}

/// Encapsulation. `rand` has `encaps_rand_len` bytes. Returns the
/// ciphertext and the shared key, or None if a length is wrong.
pub fn encaps(p: &Params, pk: &[u8], rand: &[u8]) -> Option<(Vec<u8>, [u8; HASH])> {
    if pk.len() != p.pk_len() || rand.len() != p.encaps_rand_len() {
        return None;
    }
    let fq = Field::new(p.q);
    let mut msg = Vec::new();
    if p.lpr {
        append(&mut msg, rand);
    } else {
        msg = small_encode(p, &short_from_bytes(p, rand));
    }
    let ct = hide(p, &fq, &msg, pk, &hash(4, pk, &[]));
    let key = session(p, 1, &msg, &ct);
    Some((ct, key))
}

/// Decapsulation. A bad ciphertext gives a key that only the holder of
/// the secret key can compute. Returns None only if a length is wrong.
pub fn decaps(p: &Params, sk: &[u8], ct: &[u8]) -> Option<[u8; HASH]> {
    if sk.len() != p.sk_len() || ct.len() != p.ct_len() {
        return None;
    }
    let fq = Field::new(p.q);
    let pk_at = p.inner_sk_len();
    let rho_at = pk_at + p.pk_len();
    let hash_at = rho_at + p.input_len();
    let pk = &sk[pk_at..rho_at];
    let rho = &sk[rho_at..hash_at];
    let mut msg = decrypt(p, &fq, &ct[..p.inner_ct_len()], &sk[..pk_at]);
    let again = hide(p, &fq, &msg, pk, &sk[hash_at..]);
    let mut diff = 0;
    let mut i = 0;
    while i < ct.len() {
        diff |= (ct[i] ^ again[i]) as i32;
        i += 1;
    }
    let bad = nonzero_mask(diff) as u8;
    i = 0;
    while i < msg.len() {
        msg[i] ^= bad & (msg[i] ^ rho[i]);
        i += 1;
    }
    Some(session(p, 1 - (bad & 1), &msg, ct))
}
