// FrodoKEM and eFrodoKEM: key encapsulation from plain learning with
// errors, at sizes 640, 976 and 1344, with the matrix A from AES-128 or
// from SHAKE128.
//
// Written from the specification "FrodoKEM: Learning With Errors Key
// Encapsulation" (the version submitted to ISO) and the formats of its
// reference implementation (MIT, microsoft/PQCrypto-LWEKE). eFrodoKEM is
// the round 3 scheme, for keys that see few ciphertexts. FrodoKEM adds a
// salt and a longer seed. The functions are derandomized: the caller
// supplies the random bytes.
//
// Matrices hold u16 that wrap at 2^16, since q is 2^15 or 2^16. A is never
// stored, only one row at a time.
//
// Plain loops only, so the file builds with both rustc and the Rattle
// Rust dialect.

use aes::Aes;
use sha3::Sponge;

const NBAR: usize = 8;
const SEED_A: usize = 16;

#[derive(Clone, Copy)]
pub struct Params {
    n: usize,
    logq: usize,
    /// Message bits in each entry of an 8 by 8 matrix.
    bits: usize,
    aes: bool,
    /// FrodoKEM if true, eFrodoKEM if false.
    salted: bool,
}

pub const FRODO640_AES: Params = Params { n: 640, logq: 15, bits: 2, aes: true, salted: true };
pub const FRODO640_SHAKE: Params = Params { n: 640, logq: 15, bits: 2, aes: false, salted: true };
pub const FRODO976_AES: Params = Params { n: 976, logq: 16, bits: 3, aes: true, salted: true };
pub const FRODO976_SHAKE: Params = Params { n: 976, logq: 16, bits: 3, aes: false, salted: true };
pub const FRODO1344_AES: Params = Params { n: 1344, logq: 16, bits: 4, aes: true, salted: true };
pub const FRODO1344_SHAKE: Params = Params { n: 1344, logq: 16, bits: 4, aes: false, salted: true };
pub const EFRODO640_AES: Params = Params { n: 640, logq: 15, bits: 2, aes: true, salted: false };
pub const EFRODO640_SHAKE: Params = Params { n: 640, logq: 15, bits: 2, aes: false, salted: false };
pub const EFRODO976_AES: Params = Params { n: 976, logq: 16, bits: 3, aes: true, salted: false };
pub const EFRODO976_SHAKE: Params = Params { n: 976, logq: 16, bits: 3, aes: false, salted: false };
pub const EFRODO1344_AES: Params = Params { n: 1344, logq: 16, bits: 4, aes: true, salted: false };
pub const EFRODO1344_SHAKE: Params = Params { n: 1344, logq: 16, bits: 4, aes: false, salted: false };

// The error distributions, as cumulative tables scaled to 2^15.
const CDF640: [u16; 13] =
    [4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767];
const CDF976: [u16; 11] =
    [5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767];
const CDF1344: [u16; 7] = [9142, 23462, 30338, 32361, 32725, 32765, 32767];

impl Params {
    /// Bytes of the shared key, of the message and of the key's hash.
    pub fn key_len(&self) -> usize {
        8 * self.bits
    }

    /// Bytes of the seed for the secret matrices.
    fn seed_se_len(&self) -> usize {
        if self.salted {
            2 * self.key_len()
        } else {
            self.key_len()
        }
    }

    fn salt_len(&self) -> usize {
        if self.salted {
            2 * self.key_len()
        } else {
            0
        }
    }

    /// Random bytes that key generation takes.
    pub fn keygen_rand_len(&self) -> usize {
        self.key_len() + self.seed_se_len() + SEED_A
    }

    /// Random bytes that encapsulation takes.
    pub fn encaps_rand_len(&self) -> usize {
        self.key_len() + self.salt_len()
    }

    /// Bytes of an n by 8 matrix, packed.
    fn wide_len(&self) -> usize {
        self.logq * self.n
    }

    pub fn pk_len(&self) -> usize {
        SEED_A + self.wide_len()
    }

    pub fn sk_len(&self) -> usize {
        self.key_len() + self.pk_len() + 2 * self.n * NBAR + self.key_len()
    }

    pub fn ct_len(&self) -> usize {
        self.wide_len() + 8 * self.logq + self.salt_len()
    }

    fn qmask(&self) -> u16 {
        ((1u32 << self.logq as u32) - 1) as u16
    }

    fn sponge(&self) -> Sponge {
        if self.n == 640 {
            Sponge::shake128()
        } else {
            Sponge::shake256()
        }
    }
}

// ---- Sampling ----

/// Turns uniform 16-bit values into errors, without branches on them.
fn to_errors(table: &[u16], s: &mut [u16]) {
    let mut i = 0;
    while i < s.len() {
        let r = s[i] >> 1;
        let sign = s[i] & 1;
        let mut e = 0u16;
        let mut j = 0;
        while j < table.len() - 1 {
            // Both are below 2^15, so the top bit says whether table < r.
            e += table[j].wrapping_sub(r) >> 15;
            j += 1;
        }
        // Negates e if sign is 1.
        s[i] = (0u16.wrapping_sub(sign) ^ e).wrapping_add(sign);
        i += 1;
    }
}

/// `count` errors from SHAKE(label || seed).
fn sample(p: &Params, label: u8, seed: &[u8], count: usize) -> Vec<u16> {
    let mut xof = p.sponge();
    xof.absorb(&[label]);
    xof.absorb(seed);
    let mut bytes = vec![0u8; 2 * count];
    xof.squeeze(&mut bytes);
    let mut s = vec![0u16; count];
    let mut i = 0;
    while i < count {
        s[i] = (bytes[2 * i] as u16) | ((bytes[2 * i + 1] as u16) << 8);
        i += 1;
    }
    if p.n == 640 {
        to_errors(&CDF640, &mut s);
    } else if p.n == 976 {
        to_errors(&CDF976, &mut s);
    } else {
        to_errors(&CDF1344, &mut s);
    }
    s
}

/// The public matrix A, made row by row.
struct Matrix {
    aes: Option<Aes>,
    seed: [u8; SEED_A],
}

impl Matrix {
    fn new(p: &Params, seed: &[u8]) -> Matrix {
        let mut copy = [0u8; SEED_A];
        let mut i = 0;
        while i < SEED_A {
            copy[i] = seed[i];
            i += 1;
        }
        let aes = if p.aes { Some(Aes::new(seed)) } else { None };
        Matrix { aes: aes, seed: copy }
    }

    /// Row i, as bytes: every entry is two of them, low byte first.
    fn row(&self, i: usize, out: &mut [u8]) {
        let lo = i as u8;
        let hi = (i >> 8) as u8;
        match &self.aes {
            Some(aes) => {
                // Block j / 8 encrypts (i, j, 0, ...) as 16-bit values.
                let mut at = 0;
                while at < out.len() {
                    let mut four = [0u8; 64];
                    let mut b = 0;
                    while b < 4 {
                        let j = (at + 16 * b) / 2;
                        four[16 * b] = lo;
                        four[16 * b + 1] = hi;
                        four[16 * b + 2] = j as u8;
                        four[16 * b + 3] = (j >> 8) as u8;
                        b += 1;
                    }
                    aes.encrypt4(&mut four);
                    b = 0;
                    while b < 64 && at < out.len() {
                        out[at] = four[b];
                        at += 1;
                        b += 1;
                    }
                }
            }
            None => {
                let mut xof = Sponge::shake128();
                xof.absorb(&[lo, hi]);
                xof.absorb(&self.seed);
                xof.squeeze(out);
            }
        }
    }
}

// ---- Matrix arithmetic ----

/// A s + e, where s holds the 8 columns one after another and e and the
/// result are n by 8 by rows.
fn mul_right(p: &Params, seed: &[u8], s: &[u16], e: &[u16]) -> Vec<u16> {
    let a = Matrix::new(p, seed);
    let mut bytes = vec![0u8; 2 * p.n];
    let mut row = vec![0u16; p.n];
    let mut out = vec![0u16; p.n * NBAR];
    let mut i = 0;
    while i < p.n {
        a.row(i, &mut bytes);
        let mut j = 0;
        while j < p.n {
            row[j] = (bytes[2 * j] as u16) | ((bytes[2 * j + 1] as u16) << 8);
            j += 1;
        }
        let mut k = 0;
        while k < NBAR {
            let col = &s[k * p.n..(k + 1) * p.n];
            let mut sum = e[i * NBAR + k];
            j = 0;
            while j < p.n {
                sum = sum.wrapping_add(row[j].wrapping_mul(col[j]));
                j += 1;
            }
            out[i * NBAR + k] = sum;
            k += 1;
        }
        i += 1;
    }
    out
}

/// s A + e, where all but A are 8 by n by rows.
fn mul_left(p: &Params, seed: &[u8], s: &[u16], e: &[u16]) -> Vec<u16> {
    let a = Matrix::new(p, seed);
    let mut bytes = vec![0u8; 2 * p.n];
    let mut row = vec![0u16; p.n];
    let mut out = vec![0u16; p.n * NBAR];
    let mut j = 0;
    while j < out.len() {
        out[j] = e[j];
        j += 1;
    }
    let mut i = 0;
    while i < p.n {
        a.row(i, &mut bytes);
        j = 0;
        while j < p.n {
            row[j] = (bytes[2 * j] as u16) | ((bytes[2 * j + 1] as u16) << 8);
            j += 1;
        }
        let mut k = 0;
        while k < NBAR {
            let c = s[k * p.n + i];
            let line = &mut out[k * p.n..(k + 1) * p.n];
            j = 0;
            while j < p.n {
                line[j] = line[j].wrapping_add(c.wrapping_mul(row[j]));
                j += 1;
            }
            k += 1;
        }
        i += 1;
    }
    out
}

// ---- Encodings ----

fn append(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut i = 0;
    while i < bytes.len() {
        out.push(bytes[i]);
        i += 1;
    }
}

/// Appends logq bits of every entry, high bits first. The number of
/// entries is a multiple of 8.
fn pack(p: &Params, out: &mut Vec<u8>, m: &[u16]) {
    let mut acc = 0u32;
    let mut have = 0;
    let mut i = 0;
    while i < m.len() {
        acc = (acc << p.logq as u32) | (m[i] & p.qmask()) as u32;
        have += p.logq;
        while have >= 8 {
            have -= 8;
            out.push((acc >> have as u32) as u8);
        }
        acc &= 255;
        i += 1;
    }
}

fn unpack(p: &Params, bytes: &[u8], count: usize) -> Vec<u16> {
    let mut m = vec![0u16; count];
    let mut acc = 0u32;
    let mut have = 0;
    let mut at = 0;
    let mut i = 0;
    while i < count {
        while have < p.logq {
            acc = (acc << 8) | bytes[at] as u32;
            at += 1;
            have += 8;
        }
        have -= p.logq;
        m[i] = ((acc >> have as u32) as u16) & p.qmask();
        acc &= 255;
        i += 1;
    }
    m
}

/// Adds the message to an 8 by 8 matrix, in the top bits of each entry.
fn add_message(p: &Params, m: &mut [u16], msg: &[u8]) {
    let mut i = 0;
    while i < NBAR * NBAR {
        let mut v = 0u16;
        let mut b = 0;
        while b < p.bits {
            let at = i * p.bits + b;
            v |= (((msg[at / 8] >> (at % 8) as u32) & 1) as u16) << b as u32;
            b += 1;
        }
        m[i] = m[i].wrapping_add(v << (p.logq - p.bits) as u32);
        i += 1;
    }
}

/// Rounds each entry of an 8 by 8 matrix to its message bits.
fn read_message(p: &Params, m: &[u16]) -> Vec<u8> {
    let mut msg = vec![0u8; p.key_len()];
    let shift = (p.logq - p.bits) as u32;
    let mut i = 0;
    while i < NBAR * NBAR {
        let v = (m[i] & p.qmask()).wrapping_add(1 << (shift - 1)) >> shift;
        let mut b = 0;
        while b < p.bits {
            let at = i * p.bits + b;
            msg[at / 8] |= (((v >> b as u32) & 1) as u8) << (at % 8) as u32;
            b += 1;
        }
        i += 1;
    }
    msg
}

// ---- The KEM ----

/// SHAKE over up to three parts.
fn hash(p: &Params, x: &[u8], y: &[u8], z: &[u8], len: usize) -> Vec<u8> {
    let mut h = p.sponge();
    h.absorb(x);
    h.absorb(y);
    h.absorb(z);
    let mut out = vec![0u8; len];
    h.squeeze(&mut out);
    out
}

/// Encrypts msg under pk with the errors that seed_se gives. Returns the
/// ciphertext without its salt.
fn encrypt(p: &Params, pk: &[u8], msg: &[u8], seed_se: &[u8]) -> Vec<u8> {
    let wide = p.n * NBAR;
    let r = sample(p, 0x96, seed_se, 2 * wide + NBAR * NBAR);
    let s = &r[..wide];
    let c1 = mul_left(p, &pk[..SEED_A], s, &r[wide..2 * wide]);
    // V = s B + e'', plus the message.
    let b = unpack(p, &pk[SEED_A..], wide);
    let mut v = [0u16; NBAR * NBAR];
    let mut i = 0;
    while i < NBAR {
        let mut k = 0;
        while k < NBAR {
            let mut sum = r[2 * wide + i * NBAR + k];
            let mut j = 0;
            while j < p.n {
                sum = sum.wrapping_add(s[i * p.n + j].wrapping_mul(b[j * NBAR + k]));
                j += 1;
            }
            v[i * NBAR + k] = sum;
            k += 1;
        }
        i += 1;
    }
    add_message(p, &mut v, msg);
    let mut ct = Vec::new();
    pack(p, &mut ct, &c1);
    pack(p, &mut ct, &v);
    ct
}

/// Key generation from `keygen_rand_len` random bytes. Returns (pk, sk),
/// or None if the length is wrong.
pub fn keygen(p: &Params, rand: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if rand.len() != p.keygen_rand_len() {
        return None;
    }
    let reject = &rand[..p.key_len()];
    let seed_se = &rand[p.key_len()..p.key_len() + p.seed_se_len()];
    let z = &rand[p.key_len() + p.seed_se_len()..];
    let mut pk = hash(p, z, &[], &[], SEED_A);
    let wide = p.n * NBAR;
    let r = sample(p, 0x5f, seed_se, 2 * wide);
    let b = mul_right(p, &pk, &r[..wide], &r[wide..]);
    pack(p, &mut pk, &b);
    let mut sk = Vec::new();
    append(&mut sk, reject);
    append(&mut sk, &pk);
    let mut i = 0;
    while i < wide {
        sk.push(r[i] as u8);
        sk.push((r[i] >> 8) as u8);
        i += 1;
    }
    append(&mut sk, &hash(p, &pk, &[], &[], p.key_len()));
    Some((pk, sk))
}

/// Encapsulation from `encaps_rand_len` random bytes: the message and,
/// for FrodoKEM, the salt. Returns the ciphertext and the shared key, or
/// None if a length is wrong.
pub fn encaps(p: &Params, pk: &[u8], rand: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if pk.len() != p.pk_len() || rand.len() != p.encaps_rand_len() {
        return None;
    }
    let pkh = hash(p, pk, &[], &[], p.key_len());
    let g = hash(p, &pkh, rand, &[], p.seed_se_len() + p.key_len());
    let mut ct = encrypt(p, pk, &rand[..p.key_len()], &g[..p.seed_se_len()]);
    append(&mut ct, &rand[p.key_len()..]);
    let key = hash(p, &ct, &g[p.seed_se_len()..], &[], p.key_len());
    Some((ct, key))
}

/// Decapsulation. A bad ciphertext gives a key that only the holder of
/// the secret key can compute. Returns None only if a length is wrong.
pub fn decaps(p: &Params, sk: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    if sk.len() != p.sk_len() || ct.len() != p.ct_len() {
        return None;
    }
    let wide = p.n * NBAR;
    let pk_at = p.key_len();
    let s_at = pk_at + p.pk_len();
    let pkh_at = s_at + 2 * wide;
    let pk = &sk[pk_at..s_at];
    let body = ct.len() - p.salt_len();
    let c1 = unpack(p, ct, wide);
    let mut m = unpack(p, &ct[p.wide_len()..], NBAR * NBAR);
    // M = C2 - C1 S, with the columns of S one after another.
    let mut i = 0;
    while i < NBAR {
        let mut k = 0;
        while k < NBAR {
            let mut sum = m[i * NBAR + k];
            let mut j = 0;
            while j < p.n {
                let at = s_at + 2 * (k * p.n + j);
                let s = (sk[at] as u16) | ((sk[at + 1] as u16) << 8);
                sum = sum.wrapping_sub(c1[i * p.n + j].wrapping_mul(s));
                j += 1;
            }
            m[i * NBAR + k] = sum;
            k += 1;
        }
        i += 1;
    }
    let msg = read_message(p, &m);
    let g = hash(p, &sk[pkh_at..], &msg, &ct[body..], p.seed_se_len() + p.key_len());
    let again = encrypt(p, pk, &msg, &g[..p.seed_se_len()]);
    let mut diff = 0u8;
    i = 0;
    while i < body {
        diff |= ct[i] ^ again[i];
        i += 1;
    }
    // All ones if the ciphertexts differ.
    let bad = ((0u32.wrapping_sub(diff as u32)) >> 31) as u8 * 255;
    let mut k = vec![0u8; p.key_len()];
    i = 0;
    while i < p.key_len() {
        let good = g[p.seed_se_len() + i];
        k[i] = good ^ (bad & (good ^ sk[i]));
        i += 1;
    }
    Some(hash(p, ct, &k, &[], p.key_len()))
}
