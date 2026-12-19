// Falcon signing: a lattice point near the hashed message, drawn with fast
// Fourier sampling from a Gaussian around it.
//
// Follows sign.c and rng.c of the Falcon reference implementation, to the
// order of the floating-point operations, so that equal seeds give equal
// signatures; see ../LICENSE-falcon.

use crate::fpr;
use crate::fpr::Fpr;
use sha3::Sponge;

/// The ChaCha20 stream that the sampler reads, with eight blocks at a time
/// interleaved by words.
struct Stream {
    state: [u32; 12],
    counter: u64,
    buf: [u8; 512],
    at: usize,
}

impl Stream {
    fn new(seed: &mut Sponge) -> Stream {
        let mut b = [0u8; 56];
        seed.squeeze(&mut b);
        let mut words = [0u32; 14];
        let mut i = 0;
        while i < 56 {
            words[i / 4] |= (b[i] as u32) << (8 * (i % 4)) as u32;
            i += 1;
        }
        let mut state = [0u32; 12];
        i = 0;
        while i < 12 {
            state[i] = words[i];
            i += 1;
        }
        let counter = words[12] as u64 | (words[13] as u64) << 32;
        let mut s = Stream { state, counter, buf: [0; 512], at: 0 };
        s.refill();
        s
    }

    fn refill(&mut self) {
        let mut block = 0;
        while block < 8 {
            let mut start = [0u32; 16];
            start[0] = 0x61707865;
            start[1] = 0x3320646e;
            start[2] = 0x79622d32;
            start[3] = 0x6b206574;
            let mut i = 0;
            while i < 12 {
                start[4 + i] = self.state[i];
                i += 1;
            }
            start[14] ^= self.counter as u32;
            start[15] ^= (self.counter >> 32) as u32;
            let mut x = start;
            i = 0;
            while i < 10 {
                quarter(&mut x, 0, 4, 8, 12);
                quarter(&mut x, 1, 5, 9, 13);
                quarter(&mut x, 2, 6, 10, 14);
                quarter(&mut x, 3, 7, 11, 15);
                quarter(&mut x, 0, 5, 10, 15);
                quarter(&mut x, 1, 6, 11, 12);
                quarter(&mut x, 2, 7, 8, 13);
                quarter(&mut x, 3, 4, 9, 14);
                i += 1;
            }
            i = 0;
            while i < 64 {
                let word = x[i / 4].wrapping_add(start[i / 4]);
                self.buf[4 * block + 32 * (i / 4) + i % 4] = (word >> (8 * (i % 4)) as u32) as u8;
                i += 1;
            }
            self.counter = self.counter.wrapping_add(1);
            block += 1;
        }
        self.at = 0;
    }

    fn byte(&mut self) -> u32 {
        let b = self.buf[self.at];
        self.at += 1;
        if self.at == 512 {
            self.refill();
        }
        b as u32
    }

    fn word(&mut self) -> u64 {
        // The last nine bytes of a buffer are never used for a word.
        if self.at >= 503 {
            self.refill();
        }
        let mut w = 0u64;
        let mut i = 0;
        while i < 8 {
            w |= (self.buf[self.at + i] as u64) << (8 * i) as u32;
            i += 1;
        }
        self.at += 8;
        w
    }
}

fn quarter(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(16);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(12);
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(8);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(7);
}

/// What the sampler needs besides its center and deviation.
struct Sampler {
    stream: Stream,
    sigma_min: Fpr,
    inv_sigma: Fpr,
}

/// 1 / (2 * 1.8205^2).
const INV_2SQRSIGMA0: Fpr = 4594603506513722306;

/// 2^72 times the chance that the size of a Gaussian of deviation 1.8205 is
/// above 0, 1, 2 and so on, in three parts of 24 bits.
const ABOVE: [[u32; 3]; 18] = [
    [10745844, 3068844, 3741698],
    [5559083, 1580863, 8248194],
    [2260429, 13669192, 2736639],
    [708981, 4421575, 10046180],
    [169348, 7122675, 4136815],
    [30538, 13063405, 7650655],
    [4132, 14505003, 7826148],
    [417, 16768101, 11363290],
    [31, 8444042, 8086568],
    [1, 12844466, 265321],
    [0, 1232676, 13644283],
    [0, 38047, 9111839],
    [0, 870, 6138264],
    [0, 14, 12545723],
    [0, 0, 3104126],
    [0, 0, 28824],
    [0, 0, 198],
    [0, 0, 1],
];

/// Half a Gaussian of deviation 1.8205 around 0.
fn half_gaussian(s: &mut Stream) -> i64 {
    let low = s.word();
    let high = s.byte();
    let v0 = low as u32 & 0xffffff;
    let v1 = (low >> 24) as u32 & 0xffffff;
    let v2 = (low >> 48) as u32 | (high << 16);
    let mut z = 0;
    let mut i = 0;
    while i < 18 {
        let mut borrow = v0.wrapping_sub(ABOVE[i][2]) >> 31;
        borrow = v1.wrapping_sub(ABOVE[i][1]).wrapping_sub(borrow) >> 31;
        borrow = v2.wrapping_sub(ABOVE[i][0]).wrapping_sub(borrow) >> 31;
        z += borrow as i64;
        i += 1;
    }
    z
}

/// True with probability c * exp(-x), for x >= 0.
fn bernoulli_exp(s: &mut Stream, x: Fpr, c: Fpr) -> bool {
    // x = k log 2 + r
    let k = fpr::trunc(fpr::mul(x, fpr::INV_LOG2));
    let r = fpr::sub(x, fpr::mul(fpr::of(k), fpr::LOG2));
    // k is at most 63, beyond which the chance is below 2^-64.
    let k = k as u32;
    let over = (63u32.wrapping_sub(k) >> 31).wrapping_neg();
    let k = k ^ ((k ^ 63) & over);
    let z = (fpr::expm_p63(r, c) << 1).wrapping_sub(1) >> k;
    // Compare with random bytes, from the top, until they differ.
    let mut i = 64;
    loop {
        i -= 8;
        let w = s.byte().wrapping_sub((z >> i as u32) as u32 & 0xff);
        if w != 0 || i == 0 {
            return w >> 31 == 1;
        }
    }
}

/// An integer from the Gaussian around mu of deviation 1 / inv_sigma.
fn sample(s: &mut Sampler, mu: Fpr, inv_sigma: Fpr) -> Fpr {
    let base = fpr::floor(mu);
    let r = fpr::sub(mu, fpr::of(base));
    let dss = fpr::half(fpr::sqr(inv_sigma));
    let ccs = fpr::mul(inv_sigma, s.sigma_min);
    loop {
        let z0 = half_gaussian(&mut s.stream);
        let b = (s.stream.byte() & 1) as i64;
        let z = b + (2 * b - 1) * z0;
        let x = fpr::mul(fpr::sqr(fpr::sub(fpr::of(z), r)), dss);
        let x = fpr::sub(x, fpr::mul(fpr::of(z0 * z0), INV_2SQRSIGMA0));
        if bernoulli_exp(&mut s.stream, x, ccs) {
            return fpr::of(base + z);
        }
    }
}

/// Replaces (t0, t1) by a sample around it, for the Gram matrix
/// [[g00, g01], [adj(g01), g11]], which is overwritten.
fn sample_fft(
    s: &mut Sampler,
    t0: &mut [Fpr],
    t1: &mut [Fpr],
    g00: &mut [Fpr],
    g01: &mut [Fpr],
    g11: &mut [Fpr],
) {
    let n = t0.len();
    if n == 1 {
        let leaf = fpr::mul(fpr::sqrt(g00[0]), s.inv_sigma);
        t0[0] = sample(s, t0[0], leaf);
        t1[0] = sample(s, t1[0], leaf);
        return;
    }
    let h = n / 2;
    fpr::poly_ldl(g00, g01, g11);
    // Each diagonal entry d of D gives the half-size matrix
    // [[d0, d1], [adj(d1), d0]].
    let mut a0 = vec![0u64; h];
    let mut a1 = vec![0u64; h];
    fpr::poly_split(g00, &mut a0, &mut a1);
    let mut b0 = vec![0u64; h];
    let mut b1 = vec![0u64; h];
    fpr::poly_split(g11, &mut b0, &mut b1);

    let mut u0 = vec![0u64; h];
    let mut u1 = vec![0u64; h];
    fpr::poly_split(t1, &mut u0, &mut u1);
    let mut again = b0.clone();
    sample_fft(s, &mut u0, &mut u1, &mut b0, &mut b1, &mut again);
    let mut z1 = vec![0u64; n];
    fpr::poly_merge(&mut z1, &u0, &u1);

    // t0 += (t1 - z1) * l10
    fpr::poly_sub(t1, &z1);
    fpr::poly_mul(g01, t1);
    fpr::poly_add(t0, g01);
    t1.copy_from_slice(&z1);

    fpr::poly_split(t0, &mut u0, &mut u1);
    again.copy_from_slice(&a0);
    sample_fft(s, &mut u0, &mut u1, &mut a0, &mut a1, &mut again);
    fpr::poly_merge(t0, &u0, &u1);
}

fn transform(f: &[i32], negate: bool) -> Vec<Fpr> {
    let mut r = vec![0u64; f.len()];
    let mut i = 0;
    while i < f.len() {
        r[i] = fpr::of(f[i] as i64);
        i += 1;
    }
    fpr::fft(&mut r);
    if negate {
        fpr::poly_neg(&mut r);
    }
    r
}

/// The secret basis [[g, -f], [G, -F]], transformed.
struct Basis {
    b00: Vec<Fpr>,
    b01: Vec<Fpr>,
    b10: Vec<Fpr>,
    b11: Vec<Fpr>,
}

/// One try at (s1, s2) with s1 + s2 h = c. May be too long.
fn try_sign(s: &mut Sampler, b: &Basis, c: &[u32]) -> (Vec<i64>, Vec<i64>) {
    let n = c.len();
    let mut g00 = b.b00.clone();
    fpr::poly_norm(&mut g00);
    let mut t = b.b01.clone();
    fpr::poly_norm(&mut t);
    fpr::poly_add(&mut g00, &t);

    let mut g01 = b.b01.clone();
    fpr::poly_mul_adj(&mut g01, &b.b11);
    t.copy_from_slice(&b.b00);
    fpr::poly_mul_adj(&mut t, &b.b10);
    fpr::poly_add(&mut g01, &t);

    let mut g11 = b.b10.clone();
    fpr::poly_norm(&mut g11);
    t.copy_from_slice(&b.b11);
    fpr::poly_norm(&mut t);
    fpr::poly_add(&mut g11, &t);

    // The target (c, 0), in terms of the basis.
    let mut t0 = vec![0u64; n];
    let mut i = 0;
    while i < n {
        t0[i] = fpr::of(c[i] as i64);
        i += 1;
    }
    fpr::fft(&mut t0);
    let mut t1 = t0.clone();
    fpr::poly_mul(&mut t1, &b.b01);
    fpr::mul_const(&mut t1, fpr::neg(fpr::INVERSE_OF_Q));
    fpr::poly_mul(&mut t0, &b.b11);
    fpr::mul_const(&mut t0, fpr::INVERSE_OF_Q);

    sample_fft(s, &mut t0, &mut t1, &mut g00, &mut g01, &mut g11);

    // The lattice point (t0, t1) B.
    let mut x = t0.clone();
    fpr::poly_mul(&mut x, &b.b00);
    t.copy_from_slice(&t1);
    fpr::poly_mul(&mut t, &b.b10);
    fpr::poly_add(&mut x, &t);
    fpr::poly_mul(&mut t0, &b.b01);
    fpr::poly_mul(&mut t1, &b.b11);
    fpr::poly_add(&mut t1, &t0);
    fpr::ifft(&mut x);
    fpr::ifft(&mut t1);

    let mut s1 = vec![0i64; n];
    let mut s2 = vec![0i64; n];
    i = 0;
    while i < n {
        s1[i] = c[i] as i64 - fpr::rint(x[i]);
        s2[i] = -fpr::rint(t1[i]);
        i += 1;
    }
    (s1, s2)
}

/// The s2 of a signature on the hashed message c, with the norm of
/// (s1, s2) within `bound` and an encoding of at most `max_len` bytes.
pub fn sign(
    f: &[i32],
    g: &[i32],
    big_f: &[i32],
    big_g: &[i32],
    c: &[u32],
    seed: &[u8],
    bound: u64,
    max_len: usize,
) -> Vec<u8> {
    let large = f.len() == 1024;
    let mut xof = Sponge::shake256();
    xof.absorb(seed);
    let basis = Basis {
        b00: transform(g, false),
        b01: transform(f, true),
        b10: transform(big_g, false),
        b11: transform(big_f, true),
    };
    loop {
        let mut s = Sampler {
            stream: Stream::new(&mut xof),
            sigma_min: if large { 4608525754002622308 } else { 4608433670533905013 },
            inv_sigma: if large { 4573496814039276259 } else { 4573606369665796042 },
        };
        let (s1, s2) = try_sign(&mut s, &basis, c);
        let mut norm = 0u64;
        let mut i = 0;
        while i < s1.len() {
            norm += square(s1[i]) + square(s2[i]);
            i += 1;
        }
        if norm <= bound {
            if let Some(bytes) = compress(&s2, max_len) {
                return bytes;
            }
        }
    }
}

/// x^2, or something larger than any bound if x is far too large.
fn square(x: i64) -> u64 {
    if x < -(1 << 20) || x > 1 << 20 {
        1 << 40
    } else {
        (x * x) as u64
    }
}

/// The encoding that `decode_sig` undoes. None if it would be longer than
/// `max_len`, or if a value is above 2047. Then s2 is thrown away, and how long
/// this took may tell something about it. Otherwise s2 is public by now.
fn compress(s2: &[i64], max_len: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut have = 0u32;
    let mut i = 0;
    while i < s2.len() {
        let negative = s2[i] < 0;
        let size = if negative { -s2[i] } else { s2[i] } as u32;
        if size > 2047 {
            return None;
        }
        // A sign bit, seven low bits, and the rest as zeros before a one.
        acc = (acc << 8) | ((negative as u32) << 7) | (size & 127);
        acc = (acc << (size / 128 + 1)) | 1;
        have += 9 + size / 128;
        while have >= 8 {
            have -= 8;
            out.push((acc >> have) as u8);
        }
        i += 1;
    }
    if have > 0 {
        out.push((acc << (8 - have)) as u8);
    }
    if out.len() <= max_len {
        Some(out)
    } else {
        None
    }
}
