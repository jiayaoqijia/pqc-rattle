// NTRU, as submitted to round 3 of the NIST process: the KEMs NTRU-HPS
// (n = 509, 677, 821 and 1229) and NTRU-HRSS (n = 701 and 1373).
//
// Written from the specification "NTRU: algorithm specifications and
// supporting documentation" (2020) and its reference implementation (CC0),
// whose key and ciphertext formats it keeps. The functions are
// derandomized: the caller supplies the random bytes.
//
// Polynomials mod q are kept as u16 that wrap at 2^16, since q is a power
// of two. Those mod 3 have coefficients 0, 1 and 2. All products are in
// Z[x] / (x^n - 1), and Phi is 1 + x + ... + x^(n-1).
//
// Plain loops and fixed-size arrays only, so the file builds with both
// rustc and the Rattle Rust dialect.

use sha3::Sponge;
use sort::sort_u32;

const NMAX: usize = 1373;

type Poly = [u16; NMAX];

#[derive(Clone, Copy)]
pub struct Params {
    n: usize,
    logq: usize,
    hrss: bool,
}

pub const HPS2048509: Params = Params { n: 509, logq: 11, hrss: false };
pub const HPS2048677: Params = Params { n: 677, logq: 11, hrss: false };
pub const HPS4096821: Params = Params { n: 821, logq: 12, hrss: false };
pub const HPS40961229: Params = Params { n: 1229, logq: 12, hrss: false };
pub const HRSS701: Params = Params { n: 701, logq: 13, hrss: true };
pub const HRSS1373: Params = Params { n: 1373, logq: 14, hrss: true };

impl Params {
    /// Bytes of n - 1 coefficients mod 3, five to a byte.
    fn small_len(&self) -> usize {
        (self.n + 3) / 5
    }

    /// Bytes of a public key, which are also those of a ciphertext.
    pub fn pk_len(&self) -> usize {
        (self.logq * (self.n - 1) + 7) / 8
    }

    pub fn ct_len(&self) -> usize {
        self.pk_len()
    }

    pub fn sk_len(&self) -> usize {
        2 * self.small_len() + self.pk_len() + 32
    }

    /// Random bytes for a polynomial pair: (f, g) in key generation, or
    /// (r, m) in encapsulation.
    pub fn pair_rand_len(&self) -> usize {
        if self.hrss {
            2 * (self.n - 1)
        } else {
            (self.n - 1) + (30 * (self.n - 1) + 7) / 8
        }
    }

    /// The number of nonzero coefficients of g and m in NTRU-HPS.
    fn weight(&self) -> usize {
        (1usize << self.logq as u32) / 8 - 2
    }

    fn qmask(&self) -> u16 {
        ((1u32 << self.logq as u32) - 1) as u16
    }
}

// ---- Arithmetic ----

/// a mod 3, for any u16.
fn mod3(a: u16) -> u16 {
    let x = a as u32;
    (x - 3 * ((x * 43691) >> 17)) as u16
}

/// a b mod (2^16, x^n - 1).
fn mul(n: usize, a: &Poly, b: &Poly) -> Poly {
    let mut prod = [0u16; 2 * NMAX];
    let mut i = 0;
    while i < n {
        let c = a[i];
        let row = &mut prod[i..i + n];
        let mut j = 0;
        while j < n {
            row[j] = row[j].wrapping_add(c.wrapping_mul(b[j]));
            j += 1;
        }
        i += 1;
    }
    let mut r = [0u16; NMAX];
    i = 0;
    while i < n {
        r[i] = prod[i].wrapping_add(prod[i + n]);
        i += 1;
    }
    r
}

/// Subtracts a multiple of Phi to clear the last coefficient, mod 2^16.
fn reduce_phi(n: usize, a: &mut Poly) {
    let last = a[n - 1];
    let mut i = 0;
    while i < n {
        a[i] = a[i].wrapping_sub(last);
        i += 1;
    }
}

/// The same mod 3. Coefficients have to be below 2^14.
fn reduce_phi3(n: usize, a: &mut Poly) {
    let last = a[n - 1];
    let mut i = 0;
    while i < n {
        a[i] = mod3(a[i] + 2 * last);
        i += 1;
    }
}

/// From 0, 1, 2 to 0, 1, -1.
fn small_to_q(n: usize, a: &mut Poly) {
    let mut i = 0;
    while i < n {
        a[i] = (a[i] & 1).wrapping_sub(a[i] >> 1);
        i += 1;
    }
}

/// a mod (3, Phi), where a's coefficients stand for centered values mod q.
fn q_to_s3(p: &Params, a: &Poly) -> Poly {
    let mut r = [0u16; NMAX];
    let top = (p.logq - 1) as u32;
    // q is 1 mod 3 if logq is even, and 2 if it is odd. A negative value
    // a - q is a + 2 or a + 1 then.
    let shift = if p.logq % 2 == 0 { 2 } else { 1 };
    let mut i = 0;
    while i < p.n {
        let x = a[i] & p.qmask();
        r[i] = mod3(x + (x >> top) * shift);
        i += 1;
    }
    reduce_phi3(p.n, &mut r);
    r
}

/// The inverse of a mod (m, Phi) for m = 2 or 3, by the constant-time
/// algorithm of Bernstein and Yang (2019). Coefficients of a are 0 .. 2.
fn inverse(n: usize, three: bool, a: &Poly) -> Poly {
    let mut f = [0u16; NMAX];
    let mut g = [0u16; NMAX];
    let mut v = [0u16; NMAX];
    let mut w = [0u16; NMAX];
    w[0] = 1;
    let mut i = 0;
    while i < n {
        f[i] = 1;
        i += 1;
    }
    i = 0;
    while i < n - 1 {
        let x = a[i] + 2 * a[n - 1];
        g[n - 2 - i] = if three { mod3(x) } else { (a[i] ^ a[n - 1]) & 1 };
        i += 1;
    }
    let mut delta = 1i32;
    let mut step = 0;
    while step < 2 * (n - 1) - 1 {
        i = n - 1;
        while i > 0 {
            v[i] = v[i - 1];
            i -= 1;
        }
        v[0] = 0;
        // g(0) / f(0), negated. Values mod 3 are their own inverses.
        let c = if three { mod3(2 * g[0] * f[0]) } else { g[0] & f[0] };
        // Swap when delta > 0 and g(0) is not 0.
        let g0 = g[0] as i32;
        let swap = (-delta >> 31) & (-g0 >> 31);
        delta ^= swap & (delta ^ -delta);
        delta += 1;
        let m = swap as u16;
        i = 0;
        while i < n {
            let t = m & (f[i] ^ g[i]);
            f[i] ^= t;
            g[i] ^= t;
            let u = m & (v[i] ^ w[i]);
            v[i] ^= u;
            w[i] ^= u;
            i += 1;
        }
        i = 0;
        if three {
            while i < n {
                g[i] = mod3(g[i] + c * f[i]);
                w[i] = mod3(w[i] + c * v[i]);
                i += 1;
            }
        } else {
            while i < n {
                g[i] ^= c & f[i];
                w[i] ^= c & v[i];
                i += 1;
            }
        }
        i = 0;
        while i < n - 1 {
            g[i] = g[i + 1];
            i += 1;
        }
        g[n - 1] = 0;
        step += 1;
    }
    let mut r = [0u16; NMAX];
    i = 0;
    while i < n - 1 {
        r[i] = if three { mod3(f[0] * v[n - 2 - i]) } else { f[0] & v[n - 2 - i] };
        i += 1;
    }
    r
}

/// The inverse of a mod (2^16, Phi), lifted from mod 2 by Newton's method.
fn inverse_q(n: usize, a: &Poly) -> Poly {
    let mut bits = [0u16; NMAX];
    let mut i = 0;
    while i < n {
        bits[i] = a[i] & 1;
        i += 1;
    }
    let mut r = inverse(n, false, &bits);
    // Each round doubles the number of correct bits: 2, 4, 8, 16.
    let mut round = 0;
    while round < 4 {
        // r = r (2 - a r)
        let ar = mul(n, a, &r);
        let mut t = [0u16; NMAX];
        i = 0;
        while i < n {
            t[i] = 0u16.wrapping_sub(ar[i]);
            i += 1;
        }
        t[0] = t[0].wrapping_add(2);
        r = mul(n, &r, &t);
        // Only the class mod Phi matters.
        reduce_phi(n, &mut r);
        round += 1;
    }
    r
}

/// The message lift: m itself for HPS, and for HRSS the product of x - 1
/// with m / (x - 1) mod (3, Phi).
fn lift(p: &Params, m: &Poly) -> Poly {
    let n = p.n;
    if !p.hrss {
        let mut r = *m;
        small_to_q(n, &mut r);
        return r;
    }
    // (x - 1) b = m + c Phi for one constant c. At x = 1 this gives
    // c = -m(1) / n mod 3, and then b follows from its lowest coefficient.
    let mut sum = 0u16;
    let mut i = 0;
    while i < n {
        sum += m[i];
        i += 1;
    }
    let c = mod3(mod3(sum) * 2 * (n % 3) as u16);
    let mut b = [0u16; NMAX];
    let mut prev = 0u16;
    i = 0;
    while i < n {
        prev = mod3(prev + 2 * (m[i] + c));
        b[i] = prev;
        i += 1;
    }
    small_to_q(n, &mut b);
    let mut r = [0u16; NMAX];
    r[0] = 0u16.wrapping_sub(b[0]);
    i = 1;
    while i < n {
        r[i] = b[i - 1].wrapping_sub(b[i]);
        i += 1;
    }
    r
}

// ---- Sampling ----

/// n - 1 coefficients mod 3 from as many bytes.
fn sample_iid(n: usize, rand: &[u8]) -> Poly {
    let mut r = [0u16; NMAX];
    let mut i = 0;
    while i < n - 1 {
        r[i] = mod3(rand[i] as u16);
        i += 1;
    }
    r
}

/// Like `sample_iid`, with even coefficients negated if needed so that
/// the correlation of r with x r is not negative.
fn sample_iid_plus(n: usize, rand: &[u8]) -> Poly {
    let mut r = sample_iid(n, rand);
    let mut s = 0i32;
    let mut i = 0;
    while i < n - 1 {
        let a = (r[i] & 1) as i32 - (r[i] >> 1) as i32;
        let b = (r[i + 1] & 1) as i32 - (r[i + 1] >> 1) as i32;
        s += a * b;
        i += 1;
    }
    let flip = (s >> 31) as u16;
    i = 0;
    while i < n {
        // Negation mod 3 swaps 1 and 2.
        let negated = mod3(2 * r[i]);
        r[i] ^= flip & (r[i] ^ negated);
        i += 2;
    }
    r
}

/// A polynomial with weight / 2 coefficients of 1 and as many of 2, from
/// 30 bits per coefficient.
fn sample_fixed(p: &Params, rand: &[u8]) -> Poly {
    let n = p.n;
    let weight = p.weight();
    let mut s = [0u32; NMAX];
    let mut acc = 0u64;
    let mut have = 0u32;
    let mut at = 0;
    let mut i = 0;
    while i < n - 1 {
        while have < 30 {
            acc |= (rand[at] as u64) << have;
            at += 1;
            have += 8;
        }
        let tag = if i < weight / 2 {
            1
        } else if i < weight {
            2
        } else {
            0
        };
        // The reference implementation sorts signed numbers, so the top
        // bit is inverted here.
        s[i] = ((((acc & 0x3fffffff) as u32) << 2) | tag) ^ 0x80000000;
        acc >>= 30;
        have -= 30;
        i += 1;
    }
    sort_u32(&mut s[..n - 1]);
    let mut r = [0u16; NMAX];
    i = 0;
    while i < n - 1 {
        r[i] = (s[i] & 3) as u16;
        i += 1;
    }
    r
}

// ---- Encodings ----

fn append(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut i = 0;
    while i < bytes.len() {
        out.push(bytes[i]);
        i += 1;
    }
}

/// Appends the first n - 1 coefficients, logq bits each.
fn pack_q(p: &Params, out: &mut Vec<u8>, a: &Poly) {
    let mut acc = 0u32;
    let mut have = 0;
    let mut i = 0;
    while i < p.n - 1 {
        acc |= ((a[i] & p.qmask()) as u32) << have as u32;
        have += p.logq;
        while have >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            have -= 8;
        }
        i += 1;
    }
    if have > 0 {
        out.push(acc as u8);
    }
}

fn unpack_q(p: &Params, bytes: &[u8]) -> Poly {
    let mut a = [0u16; NMAX];
    let mut acc = 0u32;
    let mut have = 0;
    let mut at = 0;
    let mut i = 0;
    while i < p.n - 1 {
        while have < p.logq {
            acc |= (bytes[at] as u32) << have as u32;
            at += 1;
            have += 8;
        }
        a[i] = (acc as u16) & p.qmask();
        acc >>= p.logq as u32;
        have -= p.logq;
        i += 1;
    }
    a
}

/// Like `unpack_q`, with the last coefficient set so that all sum to 0.
fn unpack_sum_zero(p: &Params, bytes: &[u8]) -> Poly {
    let mut a = unpack_q(p, bytes);
    let mut sum = 0u16;
    let mut i = 0;
    while i < p.n - 1 {
        sum = sum.wrapping_add(a[i]);
        i += 1;
    }
    a[p.n - 1] = 0u16.wrapping_sub(sum);
    a
}

/// Appends the first n - 1 coefficients mod 3, five to a byte.
fn pack_3(p: &Params, out: &mut Vec<u8>, a: &Poly) {
    let mut i = 0;
    while i < p.n - 1 {
        let mut c = 0u16;
        let mut j = 5;
        while j > 0 {
            j -= 1;
            if i + j < p.n - 1 {
                c = 3 * c + a[i + j];
            }
        }
        out.push(c as u8);
        i += 5;
    }
}

fn unpack_3(p: &Params, bytes: &[u8]) -> Poly {
    let mut a = [0u16; NMAX];
    let mut i = 0;
    while i < p.n - 1 {
        let mut c = bytes[i / 5] as u32;
        let mut j = 0;
        while j < 5 && i + j < p.n - 1 {
            let third = (c * 171) >> 9;
            a[i + j] = (c - 3 * third) as u16;
            c = third;
            j += 1;
        }
        i += 5;
    }
    a
}

// ---- The KEM ----

fn sha3(x: &[u8], y: &[u8]) -> [u8; 32] {
    let mut h = Sponge::sha3_256();
    h.absorb(x);
    h.absorb(y);
    let mut out = [0u8; 32];
    h.squeeze(&mut out);
    out
}

/// Key generation from `pair_rand_len` random bytes and the 32-byte key
/// for rejected ciphertexts. Returns (pk, sk), or None if a length is
/// wrong.
pub fn keygen(p: &Params, rand: &[u8], reject_key: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if rand.len() != p.pair_rand_len() || reject_key.len() != 32 {
        return None;
    }
    let n = p.n;
    let mut f;
    let mut g;
    if p.hrss {
        f = sample_iid_plus(n, &rand[..n - 1]);
        g = sample_iid_plus(n, &rand[n - 1..]);
    } else {
        f = sample_iid(n, &rand[..n - 1]);
        g = sample_fixed(p, &rand[n - 1..]);
    }
    let mut sk = Vec::new();
    pack_3(p, &mut sk, &f);
    pack_3(p, &mut sk, &inverse(n, true, &f));
    small_to_q(n, &mut f);
    small_to_q(n, &mut g);
    // g becomes 3 g, and for HRSS 3 (x - 1) g.
    let mut i = n;
    while i > 0 {
        i -= 1;
        let below = if p.hrss {
            if i > 0 {
                g[i - 1].wrapping_sub(g[i])
            } else {
                0u16.wrapping_sub(g[i])
            }
        } else {
            g[i]
        };
        g[i] = below.wrapping_mul(3);
    }
    // One inversion gives both h = g / f and 1 / h = f / g.
    let gf_inv = inverse_q(n, &mul(n, &g, &f));
    let mut h_inv = mul(n, &mul(n, &gf_inv, &f), &f);
    reduce_phi(n, &mut h_inv);
    pack_q(p, &mut sk, &h_inv);
    let h = mul(n, &mul(n, &gf_inv, &g), &g);
    let mut pk = Vec::new();
    pack_q(p, &mut pk, &h);
    append(&mut sk, reject_key);
    Some((pk, sk))
}

/// Encapsulation from `pair_rand_len` random bytes. Returns the
/// ciphertext and the shared key, or None if a length is wrong.
pub fn encaps(p: &Params, pk: &[u8], rand: &[u8]) -> Option<(Vec<u8>, [u8; 32])> {
    if pk.len() != p.pk_len() || rand.len() != p.pair_rand_len() {
        return None;
    }
    let n = p.n;
    let mut r = sample_iid(n, &rand[..n - 1]);
    let m = if p.hrss { sample_iid(n, &rand[n - 1..]) } else { sample_fixed(p, &rand[n - 1..]) };
    let mut rm = Vec::new();
    pack_3(p, &mut rm, &r);
    pack_3(p, &mut rm, &m);
    let key = sha3(&rm, &[]);
    small_to_q(n, &mut r);
    let mut c = mul(n, &r, &unpack_sum_zero(p, pk));
    let lm = lift(p, &m);
    let mut i = 0;
    while i < n {
        c[i] = c[i].wrapping_add(lm[i]);
        i += 1;
    }
    let mut ct = Vec::new();
    pack_q(p, &mut ct, &c);
    Some((ct, key))
}

/// Decapsulation. A bad ciphertext gives a key that only the holder of
/// the secret key can compute. Returns None only if a length is wrong.
pub fn decaps(p: &Params, sk: &[u8], ct: &[u8]) -> Option<[u8; 32]> {
    if sk.len() != p.sk_len() || ct.len() != p.ct_len() {
        return None;
    }
    let n = p.n;
    let small = p.small_len();
    let key_at = 2 * small + p.pk_len();
    // Collects reasons to refuse. It is 0 for a good ciphertext.
    let mut fail = 0u32;
    // The unused bits of the last byte have to be 0.
    let used = (p.logq * (n - 1)) % 8;
    if used > 0 {
        fail |= (ct[ct.len() - 1] >> used as u32) as u32;
    }
    let c = unpack_sum_zero(p, ct);
    let mut f = unpack_3(p, sk);
    small_to_q(n, &mut f);
    let mf = q_to_s3(p, &mul(n, &c, &f));
    let mut m = mul(n, &mf, &unpack_3(p, &sk[small..]));
    reduce_phi3(n, &mut m);
    if !p.hrss {
        // m needs as many 1s as 2s, and the right weight.
        let mut ones = 0u32;
        let mut twos = 0u32;
        let mut i = 0;
        while i < n {
            ones += (m[i] & 1) as u32;
            twos += (m[i] >> 1) as u32;
            i += 1;
        }
        fail |= ones ^ twos;
        fail |= (2 * twos) ^ p.weight() as u32;
    }
    // r = (c - lift(m)) / h, which has to be small.
    let lm = lift(p, &m);
    let mut b = [0u16; NMAX];
    let mut i = 0;
    while i < n {
        b[i] = c[i].wrapping_sub(lm[i]);
        i += 1;
    }
    let mut r = mul(n, &b, &unpack_q(p, &sk[2 * small..]));
    reduce_phi(n, &mut r);
    i = 0;
    while i < n - 1 {
        // r + 1 is 0, 1 or 2 for a small coefficient.
        let x = (r[i].wrapping_add(1) & p.qmask()) as u32;
        fail |= (2u32.wrapping_sub(x)) >> 31;
        // From -1, 0, 1 to 2, 0, 1.
        r[i] = mod3((x as u16 & 3) + 2);
        i += 1;
    }
    let mut rm = Vec::new();
    pack_3(p, &mut rm, &r);
    pack_3(p, &mut rm, &m);
    let mut key = sha3(&rm, &[]);
    let other = sha3(&sk[key_at..], ct);
    // All ones if anything failed.
    let mask = ((fail | 0u32.wrapping_sub(fail)) >> 31) as u8 * 255;
    i = 0;
    while i < 32 {
        key[i] ^= mask & (key[i] ^ other[i]);
        i += 1;
    }
    Some(key)
}
