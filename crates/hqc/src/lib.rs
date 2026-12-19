// HQC (Hamming Quasi-Cyclic), the code-based KEM that NIST selected in 2025:
// HQC-1, HQC-3 and HQC-5, in the version of 2026-10-12.
//
// Written from the reference implementation (public domain) as carried by
// liboqs, whose key and ciphertext formats it keeps. A decapsulation key is
// the 32-byte seed alone. The functions are derandomized: the caller
// supplies the random bytes.
//
// Vectors of n bits are polynomials in F2[x] / (x^n - 1), kept in 64-bit
// words with the constant term in the lowest bit.
//
// Sampling y and x rejects some candidates, so how many are drawn depends
// on the key's seed, as the format requires. Everything else that touches a
// secret is written without branches or table lookups on it.
//
// Plain loops and fixed-size arrays only, so the file builds with both
// rustc and the Rattle Rust dialect.

use sha3::Sponge;

/// 64-bit words of the longest vector, n = 57637.
const WORDS: usize = 901;
/// The most errors that the Reed-Solomon code corrects.
const MAX_DELTA: usize = 29;
const MAX_N1: usize = 90;
const MAX_K: usize = 32;
const MAX_WEIGHT: usize = 150;
const SEED: usize = 32;
const SALT: usize = 16;

type Bits = [u64; WORDS];

#[derive(Clone, Copy)]
pub struct Params {
    n: usize,
    /// Symbols of a Reed-Solomon codeword.
    n1: usize,
    /// Copies of the 128-bit Reed-Muller codeword of each symbol.
    copies: usize,
    /// Bytes of a message.
    k: usize,
    /// Errors that the Reed-Solomon code corrects: n1 - k = 2 * delta.
    delta: usize,
    /// Weight of x and y.
    w: usize,
    /// Weight of r1, r2 and e.
    wr: usize,
}

pub const HQC1: Params = Params { n: 17669, n1: 46, copies: 3, k: 16, delta: 15, w: 67, wr: 76 };
pub const HQC3: Params = Params { n: 35851, n1: 56, copies: 5, k: 24, delta: 16, w: 101, wr: 114 };
pub const HQC5: Params = Params { n: 57637, n1: 90, copies: 5, k: 32, delta: 29, w: 132, wr: 150 };

impl Params {
    /// Bytes of a message, and so of the random `m` of `encaps`.
    pub fn k_len(&self) -> usize {
        self.k
    }

    /// Errors per codeword, in symbols, that `decode` corrects.
    pub fn max_errors(&self) -> usize {
        self.delta
    }

    fn words(&self) -> usize {
        (self.n + 63) / 64
    }

    fn n_bytes(&self) -> usize {
        (self.n + 7) / 8
    }

    /// Bytes of an encoded message.
    pub fn code_len(&self) -> usize {
        16 * self.n1 * self.copies
    }

    pub fn pk_len(&self) -> usize {
        SEED + self.n_bytes()
    }

    pub fn sk_len(&self) -> usize {
        SEED
    }

    pub fn ct_len(&self) -> usize {
        self.n_bytes() + self.code_len() + SALT
    }
}

// ---------------------------------------------------------------- vectors

/// Reads a vector. The flag says whether all bits at and past n were clear.
fn read_bits(p: &Params, bytes: &[u8]) -> (Bits, bool) {
    let mut v: Bits = [0; WORDS];
    let mut i = 0;
    while i < bytes.len() {
        v[i / 8] |= (bytes[i] as u64) << (8 * (i % 8)) as u32;
        i += 1;
    }
    let last = p.words() - 1;
    let over = v[last] >> (p.n % 64) as u32;
    mask_top(p, &mut v);
    (v, over == 0)
}

fn write_bits(v: &Bits, len: usize, out: &mut Vec<u8>) {
    let mut i = 0;
    while i < len {
        out.push((v[i / 8] >> (8 * (i % 8)) as u32) as u8);
        i += 1;
    }
}

/// Clears the bits at and past n. No n here is a multiple of 64.
fn mask_top(p: &Params, v: &mut Bits) {
    let last = p.words() - 1;
    v[last] &= (1u64 << (p.n % 64) as u32) - 1;
}

fn add_to(a: &mut Bits, b: &Bits) {
    let mut i = 0;
    while i < WORDS {
        a[i] ^= b[i];
        i += 1;
    }
}

/// All ones if x is 0, else 0.
fn zero_mask(x: u64) -> u64 {
    ((x | x.wrapping_neg()) >> 63).wrapping_sub(1)
}

/// The product of two polynomials of the same length, at twice the length.
fn product(a: &[u64], b: &[u64]) -> Vec<u64> {
    let n = a.len();
    let mut r: Vec<u64> = vec![0; 2 * n];
    if n <= 16 {
        let mut i = 0;
        while i < n {
            let mut bit = 0;
            while bit < 64 {
                let take = ((a[i] >> bit as u32) & 1).wrapping_neg();
                let mut carry = 0;
                let mut j = 0;
                while j < n {
                    let x = b[j] & take;
                    r[i + j] ^= (x << bit as u32) | carry;
                    // Two shifts, since one by 64 is not allowed.
                    carry = (x >> 1) >> (63 - bit) as u32;
                    j += 1;
                }
                r[i + n] ^= carry;
                bit += 1;
            }
            i += 1;
        }
        return r;
    }
    // Karatsuba, with a low half that is no shorter than the high one.
    let h = (n + 1) / 2;
    let low = product(&a[..h], &b[..h]);
    let high = product(&a[h..], &b[h..]);
    let mut sa: Vec<u64> = vec![0; h];
    let mut sb: Vec<u64> = vec![0; h];
    let mut i = 0;
    while i < h {
        sa[i] = a[i];
        sb[i] = b[i];
        if h + i < n {
            sa[i] ^= a[h + i];
            sb[i] ^= b[h + i];
        }
        i += 1;
    }
    let both = product(&sa, &sb);
    i = 0;
    while i < 2 * h {
        r[i] ^= low[i];
        r[h + i] ^= both[i] ^ low[i];
        if i < high.len() {
            r[h + i] ^= high[i];
            r[2 * h + i] ^= high[i];
        }
        i += 1;
    }
    r
}

/// a * b mod x^n - 1.
fn mul(p: &Params, a: &Bits, b: &Bits) -> Bits {
    let words = p.words();
    let wide = product(&a[..words], &b[..words]);
    let s = (p.n % 64) as u32;
    let mut r: Bits = [0; WORDS];
    let mut i = 0;
    while i < words {
        r[i] = wide[i] ^ (wide[words - 1 + i] >> s) ^ (wide[words + i] << (64 - s));
        i += 1;
    }
    mask_top(p, &mut r);
    r
}

// --------------------------------------------------------------- sampling

fn random_bits(p: &Params, xof: &mut Sponge) -> Bits {
    let mut bytes = vec![0u8; p.n_bytes()];
    xof.squeeze(&mut bytes);
    read_bits(p, &bytes).0
}

/// A vector with ones at the first `weight` places of `support`, which are
/// distinct. Goes over all words for each, so as not to show the places.
fn from_support(p: &Params, support: &[u32; MAX_WEIGHT], weight: usize) -> Bits {
    let mut v: Bits = [0; WORDS];
    let mut j = 0;
    while j < weight {
        let word = (support[j] >> 6) as u64;
        let bit = 1u64 << (support[j] & 63);
        let mut i = 0;
        while i < p.words() {
            v[i] |= bit & zero_mask(i as u64 ^ word);
            i += 1;
        }
        j += 1;
    }
    v
}

/// Uniform vector of the given weight, by rejection: for x and y.
fn sample_exact(p: &Params, xof: &mut Sponge, weight: usize) -> Bits {
    let n = p.n as u64;
    let limit = ((1u64 << 24) / n) * n;
    let inverse = (1u64 << 32) / n;
    let mut support = [0u32; MAX_WEIGHT];
    let mut count = 0;
    while count < weight {
        let mut b = [0u8; 3];
        xof.squeeze(&mut b);
        let x = b[0] as u64 | (b[1] as u64) << 8 | (b[2] as u64) << 16;
        if x >= limit {
            continue;
        }
        // x mod n. The estimated quotient is at most one too small.
        let mut r = x - ((x * inverse) >> 32) * n;
        let below = (r.wrapping_sub(n) >> 63).wrapping_neg();
        r = r.wrapping_sub(n & !below);
        let mut seen = 0;
        let mut j = 0;
        while j < count {
            seen |= zero_mask(support[j] as u64 ^ r);
            j += 1;
        }
        if seen == 0 {
            support[count] = r as u32;
            count += 1;
        }
    }
    from_support(p, &support, weight)
}

/// Nearly uniform vector of the given weight, from a fixed number of random
/// bytes: for r1, r2 and e.
fn sample_fixed(p: &Params, xof: &mut Sponge, weight: usize) -> Bits {
    let mut bytes = [0u8; 4 * MAX_WEIGHT];
    xof.squeeze(&mut bytes[..4 * weight]);
    let mut support = [0u32; MAX_WEIGHT];
    let mut i = weight;
    while i > 0 {
        i -= 1;
        let x = bytes[4 * i] as u64
            | (bytes[4 * i + 1] as u64) << 8
            | (bytes[4 * i + 2] as u64) << 16
            | (bytes[4 * i + 3] as u64) << 24;
        let place = i as u64 + ((x * (p.n - i) as u64) >> 32);
        // A place that is already taken becomes i, which can't be.
        let mut seen = 0;
        let mut j = i + 1;
        while j < weight {
            seen |= zero_mask(support[j] as u64 ^ place);
            j += 1;
        }
        support[i] = ((place & !seen) | (i as u64 & seen)) as u32;
    }
    from_support(p, &support, weight)
}

// ----------------------------------------- GF(256), mod x^8+x^4+x^3+x+1

fn gf_mul(a: u8, b: u8) -> u8 {
    let mut r = 0u8;
    let mut x = a;
    let mut i = 0;
    while i < 8 {
        r ^= x & ((b >> i as u32) & 1).wrapping_neg();
        x = (x << 1) ^ (0x1b & (x >> 7).wrapping_neg());
        i += 1;
    }
    r
}

/// The inverse, a^254, with 0 for 0.
fn gf_inv(a: u8) -> u8 {
    let mut r = 1u8;
    let mut square = a;
    let mut i = 0;
    while i < 7 {
        square = gf_mul(square, square);
        r = gf_mul(r, square);
        i += 1;
    }
    r
}

/// 3^e, for a public e. 3 generates the field's units.
fn gf_exp(e: usize) -> u8 {
    let mut r = 1u8;
    let mut i = 0;
    while i < e % 255 {
        r = gf_mul(r, 3);
        i += 1;
    }
    r
}

/// f(x), for f of degree at most `degree`.
fn gf_eval(f: &[u8; MAX_DELTA + 1], degree: usize, x: u8) -> u8 {
    let mut r = 0;
    let mut i = degree + 1;
    while i > 0 {
        i -= 1;
        r = gf_mul(r, x) ^ f[i];
    }
    r
}

/// All ones if x is not 0, else 0.
fn nonzero8(x: u8) -> u8 {
    !(zero_mask(x as u64) as u8)
}

// ---------------------------------------------------------- Reed-Solomon

/// The check symbols, then the message.
fn rs_encode(p: &Params, m: &[u8]) -> [u8; MAX_N1] {
    let checks = 2 * p.delta;
    // The generator polynomial, with roots 3^1 to 3^(2 delta).
    let mut g = [0u8; 2 * MAX_DELTA + 1];
    g[0] = 1;
    let mut i = 0;
    while i < checks {
        let root = gf_exp(i + 1);
        let mut j = i + 1;
        while j > 0 {
            g[j] = gf_mul(g[j], root) ^ g[j - 1];
            j -= 1;
        }
        g[0] = gf_mul(g[0], root);
        i += 1;
    }
    let mut c = [0u8; MAX_N1];
    i = p.k;
    while i > 0 {
        i -= 1;
        let top = m[i] ^ c[checks - 1];
        let mut j = checks - 1;
        while j > 0 {
            c[j] = c[j - 1] ^ gf_mul(top, g[j]);
            j -= 1;
        }
        c[0] = gf_mul(top, g[0]);
    }
    i = 0;
    while i < p.k {
        c[checks + i] = m[i];
        i += 1;
    }
    c
}

/// The message of the nearest codeword, if at most delta symbols are wrong.
fn rs_decode(p: &Params, c: &[u8; MAX_N1]) -> [u8; MAX_K] {
    let delta = p.delta;
    let checks = 2 * delta;

    // The codeword at the generator's roots.
    let mut syndromes = [0u8; 2 * MAX_DELTA];
    let mut i = 0;
    while i < checks {
        let root = gf_exp(i + 1);
        let mut s = 0;
        let mut j = p.n1;
        while j > 0 {
            j -= 1;
            s = gf_mul(s, root) ^ c[j];
        }
        syndromes[i] = s;
        i += 1;
    }

    // Berlekamp-Massey: sigma has a root at 3^-j for each wrong symbol j.
    // `saved` is x^(mu - rho) times the sigma of the last step that raised
    // the degree, rho, where the discrepancy was saved_d.
    let mut sigma = [0u8; MAX_DELTA + 1];
    let mut degree = 0u16;
    let mut saved = [0u8; MAX_DELTA + 1];
    let mut saved_degree = 0u16;
    let mut saved_d = 1u8;
    sigma[0] = 1;
    saved[1] = 1;
    let mut rho = 0u16.wrapping_sub(1);
    let mut mu = 0;
    while mu < checks {
        let mut d = syndromes[mu];
        i = 1;
        while i <= mu && i <= delta {
            d ^= gf_mul(sigma[i], syndromes[mu - i]);
            i += 1;
        }
        let before = sigma;
        let ratio = gf_mul(d, gf_inv(saved_d));
        i = 1;
        while i <= delta {
            sigma[i] ^= gf_mul(ratio, saved[i]);
            i += 1;
        }
        let new_degree = (mu as u16).wrapping_sub(rho).wrapping_add(saved_degree);
        let grows = (degree.wrapping_sub(new_degree) >> 15).wrapping_neg();
        let swap = grows & (nonzero8(d) as u16 * 0x101);
        let swap8 = swap as u8;
        i = delta;
        while i > 0 {
            saved[i] = (swap8 & before[i - 1]) | (!swap8 & saved[i - 1]);
            i -= 1;
        }
        saved[0] = 0;
        saved_degree ^= swap & (saved_degree ^ degree);
        degree ^= swap & (degree ^ new_degree);
        rho ^= swap & (rho ^ mu as u16);
        saved_d ^= swap8 & (saved_d ^ d);
        mu += 1;
    }

    // Forney: z = sigma * (1 + S1 x + S2 x^2 + ..) up to x^delta, and the
    // error at a root b of sigma is z(b) over the odd part of sigma at b.
    let mut z = [0u8; MAX_DELTA + 1];
    let mut odd = [0u8; MAX_DELTA + 1];
    i = 0;
    while i <= delta {
        z[i] = sigma[i];
        let mut j = 0;
        while j < i {
            z[i] ^= gf_mul(sigma[j], syndromes[i - 1 - j]);
            j += 1;
        }
        if i % 2 == 1 {
            odd[i] = sigma[i];
        }
        i += 1;
    }
    let mut m = [0u8; MAX_K];
    i = 0;
    while i < p.k {
        let b = gf_exp(255 - (checks + i));
        let wrong = !nonzero8(gf_eval(&sigma, delta, b));
        let error = gf_mul(gf_eval(&z, delta, b), gf_inv(gf_eval(&odd, delta, b)));
        m[i] = c[checks + i] ^ (wrong & error);
        i += 1;
    }
    m
}

// ----------------------------------------------------------- Reed-Muller

/// The codeword of RM(1, 7) for a byte. Bit j is b7 plus the sum of
/// b_i * t_i, where t is j with its three lowest bits inverted.
fn rm_encode(b: u8) -> [u64; 2] {
    let masks: [u64; 6] = [
        0x5555555555555555,
        0x3333333333333333,
        0x0f0f0f0f0f0f0f0f,
        0xff00ff00ff00ff00,
        0xffff0000ffff0000,
        0xffffffff00000000,
    ];
    let b = b as u64;
    let mut low = (b >> 7).wrapping_neg();
    let mut i = 0;
    while i < 6 {
        low ^= ((b >> i as u32) & 1).wrapping_neg() & masks[i];
        i += 1;
    }
    [low, low ^ ((b >> 6) & 1).wrapping_neg()]
}

/// The byte whose codeword is nearest to the given copies.
fn rm_decode(words: &[u64]) -> u8 {
    let copies = words.len() / 2;
    let mut f = [0i32; 128];
    let mut i = 0;
    while i < words.len() {
        let mut j = 0;
        while j < 64 {
            f[(64 * (i % 2) + j) ^ 7] += ((words[i] >> j as u32) & 1) as i32;
            j += 1;
        }
        i += 1;
    }
    // Hadamard transform: f[b] becomes the sum of (-1)^(b . j) * f[j].
    let mut half = 1;
    while half < 128 {
        i = 0;
        while i < 128 {
            let mut j = i;
            while j < i + half {
                let x = f[j];
                let y = f[j + half];
                f[j] = x + y;
                f[j + half] = x - y;
                j += 1;
            }
            i += 2 * half;
        }
        half *= 2;
    }
    f[0] -= 64 * copies as i32;
    // The first entry of largest size. A positive one means that b7 is set.
    let mut best = 0i32;
    let mut place = 0i32;
    let mut positive = 0i32;
    i = 0;
    while i < 128 {
        let sign = f[i] >> 31;
        let size = (f[i] ^ sign) - sign;
        let larger = (best - size) >> 31;
        best ^= larger & (best ^ size);
        place ^= larger & (place ^ i as i32);
        positive ^= larger & (positive ^ !sign);
        i += 1;
    }
    (place | (positive & 128)) as u8
}

// ------------------------------------------------------ concatenated code

fn encode_bits(p: &Params, m: &[u8]) -> Bits {
    let symbols = rs_encode(p, m);
    let mut v: Bits = [0; WORDS];
    let mut i = 0;
    while i < p.n1 {
        let word = rm_encode(symbols[i]);
        let mut j = 0;
        while j < p.copies {
            v[2 * (i * p.copies + j)] = word[0];
            v[2 * (i * p.copies + j) + 1] = word[1];
            j += 1;
        }
        i += 1;
    }
    v
}

fn decode_bits(p: &Params, v: &Bits) -> [u8; MAX_K] {
    let mut symbols = [0u8; MAX_N1];
    let each = 2 * p.copies;
    let mut i = 0;
    while i < p.n1 {
        symbols[i] = rm_decode(&v[i * each..(i + 1) * each]);
        i += 1;
    }
    rs_decode(p, &symbols)
}

/// Encodes a message of `k_len` bytes to `code_len` bytes, with the
/// error-correcting code alone.
pub fn encode(p: &Params, m: &[u8]) -> Option<Vec<u8>> {
    if m.len() != p.k {
        return None;
    }
    let mut out = Vec::new();
    write_bits(&encode_bits(p, m), p.code_len(), &mut out);
    Some(out)
}

/// Undoes `encode`, correcting errors.
pub fn decode(p: &Params, code: &[u8]) -> Option<Vec<u8>> {
    if code.len() != p.code_len() {
        return None;
    }
    let mut v: Bits = [0; WORDS];
    let mut i = 0;
    while i < code.len() {
        v[i / 8] |= (code[i] as u64) << (8 * (i % 8)) as u32;
        i += 1;
    }
    let m = decode_bits(p, &v);
    Some(m[..p.k].to_vec())
}

// -------------------------------------------------------------------- KEM

fn xof(seed: &[u8]) -> Sponge {
    let mut s = Sponge::shake256();
    s.absorb(seed);
    s
}

/// SHA3-512 of the parts and a domain byte, in two halves.
fn hash512(a: &[u8], b: &[u8], c: &[u8], domain: u8) -> ([u8; 32], [u8; 32]) {
    let mut s = Sponge::sha3_512();
    s.absorb(a);
    s.absorb(b);
    s.absorb(c);
    s.absorb(&[domain]);
    let mut first = [0u8; 32];
    let mut second = [0u8; 32];
    s.squeeze(&mut first);
    s.squeeze(&mut second);
    (first, second)
}

/// SHA3-256 of the parts and a domain byte.
fn hash256(a: &[u8], b: &[u8], c: &[u8], domain: u8) -> [u8; 32] {
    let mut s = Sponge::sha3_256();
    s.absorb(a);
    s.absorb(b);
    s.absorb(c);
    s.absorb(&[domain]);
    let mut out = [0u8; 32];
    s.squeeze(&mut out);
    out
}

struct Expanded {
    pk: Vec<u8>,
    y: Bits,
    sigma: [u8; MAX_K],
}

/// Everything that follows from the decapsulation key.
fn expand(p: &Params, seed: &[u8]) -> Expanded {
    // The byte k ties the seed to its parameter set.
    let mut kem = xof(seed);
    kem.absorb(&[p.k as u8]);
    let mut seed_pke = [0u8; SEED];
    let mut sigma = [0u8; MAX_K];
    kem.squeeze(&mut seed_pke);
    kem.squeeze(&mut sigma[..p.k]);

    let (seed_dk, seed_ek) = hash512(&seed_pke, &[], &[], 2);
    let mut secret = xof(&seed_dk);
    let y = sample_exact(p, &mut secret, p.w);
    let x = sample_exact(p, &mut secret, p.w);
    let h = random_bits(p, &mut xof(&seed_ek));
    let mut s = mul(p, &y, &h);
    add_to(&mut s, &x);

    let mut pk = seed_ek.to_vec();
    write_bits(&s, p.n_bytes(), &mut pk);
    Expanded { pk, y, sigma }
}

/// u || v, for a public key that is already split and checked.
fn encrypt(p: &Params, seed_ek: &[u8], s: &Bits, m: &[u8], theta: &[u8; 32]) -> Vec<u8> {
    let h = random_bits(p, &mut xof(seed_ek));
    let mut random = xof(theta);
    let r2 = sample_fixed(p, &mut random, p.wr);
    let e = sample_fixed(p, &mut random, p.wr);
    let r1 = sample_fixed(p, &mut random, p.wr);

    let mut u = mul(p, &r2, &h);
    add_to(&mut u, &r1);
    let mut v = mul(p, &r2, s);
    add_to(&mut v, &e);
    add_to(&mut v, &encode_bits(p, m));

    let mut out = Vec::new();
    write_bits(&u, p.n_bytes(), &mut out);
    // Only the bits that the code fills are sent.
    write_bits(&v, p.code_len(), &mut out);
    out
}

/// Makes a key pair (pk, sk) from 32 random bytes, which are the secret key.
pub fn keygen(p: &Params, seed: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if seed.len() != SEED {
        return None;
    }
    Some((expand(p, seed).pk, seed.to_vec()))
}

/// Makes a ciphertext and its shared secret from `k_len` random bytes and
/// 16 more of salt. A public key with bits set past n is refused.
pub fn encaps(p: &Params, pk: &[u8], m: &[u8], salt: &[u8]) -> Option<(Vec<u8>, [u8; 32])> {
    if pk.len() != p.pk_len() || m.len() != p.k || salt.len() != SALT {
        return None;
    }
    let (s, fits) = read_bits(p, &pk[SEED..]);
    if !fits {
        return None;
    }
    let (key, theta) = hash512(&hash256(pk, &[], &[], 1), m, salt, 0);
    let mut ct = encrypt(p, &pk[..SEED], &s, m, &theta);
    let mut i = 0;
    while i < SALT {
        ct.push(salt[i]);
        i += 1;
    }
    Some((ct, key))
}

/// The shared secret of a ciphertext. One that was not made by `encaps`
/// gives a secret that depends on the key and the ciphertext alone.
pub fn decaps(p: &Params, sk: &[u8], ct: &[u8]) -> Option<[u8; 32]> {
    if sk.len() != SEED || ct.len() != p.ct_len() {
        return None;
    }
    let keys = expand(p, sk);
    let body = p.n_bytes() + p.code_len();
    let u = read_bits(p, &ct[..p.n_bytes()]).0;
    // v is shorter than a vector, so no bit of it is past n.
    let mut noisy = read_bits(p, &ct[p.n_bytes()..body]).0;
    add_to(&mut noisy, &mul(p, &keys.y, &u));
    let m = decode_bits(p, &noisy);

    let h = hash256(&keys.pk, &[], &[], 1);
    let (key, theta) = hash512(&h, &m[..p.k], &ct[body..], 0);
    let reject = hash256(&h, &keys.sigma[..p.k], ct, 3);
    let s = read_bits(p, &keys.pk[SEED..]).0;
    let again = encrypt(p, &keys.pk[..SEED], &s, &m[..p.k], &theta);

    let mut differs = 0u8;
    let mut i = 0;
    while i < body {
        differs |= again[i] ^ ct[i];
        i += 1;
    }
    let bad = nonzero8(differs);
    let mut out = [0u8; 32];
    i = 0;
    while i < 32 {
        out[i] = (key[i] & !bad) | (reject[i] & bad);
        i += 1;
    }
    Some(out)
}
