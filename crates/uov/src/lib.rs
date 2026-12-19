// UOV (unbalanced oil and vinegar), a multivariate signature scheme from
// NIST's additional-signature process: uov-Ip, uov-Is, uov-III and uov-V.
//
// Written from the reference implementation, https://github.com/pqov/pqov at
// commit 7409e03 of 2026-12-02 (CC0 or Apache-2.0), which its own metadata
// calls "Round 3". The sets are larger than those of rounds 1 and 2, so older
// keys and signatures do not fit. What is signed is the message as it is:
// with a 16-byte salt s, the target is SHAKE256(msg || s), and the vinegar
// comes from SHAKE256(msg || s || seed || counter). P1 and P2 come from
// AES-128 in counter mode with all ten rounds; the 4-round option of the
// reference is off there by default and left out here.
//
// A public key is compressed ("pkc": a seed and P3) or expanded ("classic":
// P1, P2 and P3). A secret key is expanded, or only its seed ("skc"). All
// combinations give the same signatures. The functions are derandomized: the
// caller supplies the seed and the salt.
//
// Vectors over GF(256) have an element per byte, those over GF(16) two, the
// first in the low half. Both fields are computed 64 bits at a time, without
// tables. How many vinegars are tried until the linear system has a solution
// depends on the key, the message and the salt, as the format requires.
// Nothing else branches on a secret or uses one as an index.
//
// Plain loops and fixed-size arrays only, so the file builds with both
// rustc and the Rattle Rust dialect.

use aes::Aes;
use sha3::Sponge;

pub const SEED_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
const PK_SEED: usize = 16;
/// Words for m elements and one more, with m = 96 over GF(256).
const WORDS: usize = 13;

#[derive(Clone, Copy)]
pub struct Params {
    /// Bits of a field element: 8 for GF(256), 4 for GF(16).
    bits: usize,
    /// Variables.
    n: usize,
    /// Equations, and oil variables.
    m: usize,
}

pub const UOV_IP: Params = Params { bits: 8, n: 119, m: 45 };
pub const UOV_IS: Params = Params { bits: 4, n: 160, m: 64 };
pub const UOV_III: Params = Params { bits: 8, n: 193, m: 72 };
pub const UOV_V: Params = Params { bits: 8, n: 259, m: 96 };

/// Pairs i <= j below n.
fn triangle(n: usize) -> usize {
    n * (n + 1) / 2
}

impl Params {
    /// Vinegar variables.
    fn v(&self) -> usize {
        self.n - self.m
    }

    /// Bytes of m elements, and of v. No set leaves half a byte.
    fn m_len(&self) -> usize {
        self.m * self.bits / 8
    }

    fn v_len(&self) -> usize {
        self.v() * self.bits / 8
    }

    /// Words that hold m elements and one more.
    fn words(&self) -> usize {
        ((self.m + 1) * self.bits + 63) / 64
    }

    /// Bytes of P1, P2 and P3, the parts of the quadratic map for pairs of
    /// vinegar variables, for one of each kind, and for pairs of oil ones.
    fn p1_len(&self) -> usize {
        self.m_len() * triangle(self.v())
    }

    fn p2_len(&self) -> usize {
        self.m_len() * self.v() * self.m
    }

    fn p3_len(&self) -> usize {
        self.m_len() * triangle(self.m)
    }

    /// Bytes of a compressed public key.
    pub fn pk_len(&self) -> usize {
        PK_SEED + self.p3_len()
    }

    /// Bytes of an expanded public key.
    pub fn expanded_pk_len(&self) -> usize {
        self.p1_len() + self.p2_len() + self.p3_len()
    }

    /// Bytes of an expanded secret key. A compressed one is the seed.
    pub fn sk_len(&self) -> usize {
        SEED_LEN + self.v_len() * self.m + self.p1_len() + self.p2_len()
    }

    pub fn sig_len(&self) -> usize {
        self.v_len() + self.m_len() + SALT_LEN
    }
}

/// A vector of m elements, with room for one more. Element i is in the bits
/// from `bits * i` on.
type Row = [u64; WORDS];

/// x times the polynomial "x", in every element of a word. The fields are
/// GF(2)[x] / (x^8 + x^4 + x^3 + x + 1) and GF(2)[x] / (x^4 + x + 1).
fn times_x(p: &Params, x: u64) -> u64 {
    if p.bits == 8 {
        let top = (x >> 7) & 0x0101010101010101;
        ((x & 0x7f7f7f7f7f7f7f7f) << 1) ^ (top * 0x1b)
    } else {
        let top = (x >> 3) & 0x1111111111111111;
        ((x & 0x7777777777777777) << 1) ^ (top * 3)
    }
}

/// All ones if bit i of c is set, else 0.
fn bit_mask(c: u8, i: usize) -> u64 {
    (((c >> i as u32) & 1) as u64).wrapping_neg()
}

/// The product of two elements.
fn mul(p: &Params, a: u8, b: u8) -> u8 {
    let mut a = a as u64;
    let mut r = 0u64;
    let mut i = 0;
    while i < p.bits {
        r ^= a & bit_mask(b, i);
        a = times_x(p, a);
        i += 1;
    }
    r as u8
}

/// 1 / a, or 0 for 0: a to the power of 2^bits - 2.
fn inverse(p: &Params, a: u8) -> u8 {
    let mut square = a;
    let mut r = 1;
    let mut i = 1;
    while i < p.bits {
        square = mul(p, square, square);
        r = mul(p, r, square);
        i += 1;
    }
    r
}

/// All ones if a is 0, else 0.
fn zero_mask(a: u8) -> u64 {
    ((a as u64).wrapping_sub(1) >> 63).wrapping_neg()
}

/// Element i of a packed vector.
fn element(p: &Params, v: &[u8], i: usize) -> u8 {
    if p.bits == 8 {
        v[i]
    } else {
        (v[i / 2] >> (4 * (i % 2)) as u32) & 15
    }
}

fn row_element(p: &Params, v: &Row, i: usize) -> u8 {
    let at = p.bits * i;
    let x = (v[at / 64] >> (at % 64) as u32) as u8;
    if p.bits == 8 {
        x
    } else {
        x & 15
    }
}

/// Puts x at place i, which holds 0.
fn set_element(p: &Params, v: &mut Row, i: usize, x: u8) {
    let at = p.bits * i;
    v[at / 64] |= (x as u64) << (at % 64) as u32;
}

/// The vector at number `index` in a list of packed ones.
fn load(p: &Params, list: &[u8], index: usize) -> Row {
    let len = p.m_len();
    let from = index * len;
    let mut r = [0u64; WORDS];
    let mut i = 0;
    while i < len {
        r[i / 8] |= (list[from + i] as u64) << (8 * (i % 8)) as u32;
        i += 1;
    }
    r
}

fn store(p: &Params, v: &Row, list: &mut [u8], index: usize) {
    let len = p.m_len();
    let from = index * len;
    let mut i = 0;
    while i < len {
        list[from + i] = (v[i / 8] >> (8 * (i % 8)) as u32) as u8;
        i += 1;
    }
}

/// v times 1, x, x^2 and so on.
fn multiples(p: &Params, v: &Row) -> [Row; 8] {
    let mut r = [[0u64; WORDS]; 8];
    let words = p.words();
    let mut w = 0;
    while w < words {
        let mut x = v[w];
        let mut i = 0;
        while i < p.bits {
            r[i][w] = x;
            x = times_x(p, x);
            i += 1;
        }
        w += 1;
    }
    r
}

/// Adds c * v to `sum`, given the multiples of v. For one v and many c.
fn add_times(p: &Params, sum: &mut Row, v: &[Row; 8], c: u8) {
    let words = p.words();
    let mut i = 0;
    while i < p.bits {
        let take = bit_mask(c, i);
        let mut w = 0;
        while w < words {
            sum[w] ^= v[i][w] & take;
            w += 1;
        }
        i += 1;
    }
}

/// Adds c * v to a sum in parts, one for each bit of c. For many v that go
/// into one sum.
fn add_parts(p: &Params, parts: &mut [Row; 8], v: &Row, c: u8) {
    let words = p.words();
    let mut i = 0;
    while i < p.bits {
        let take = bit_mask(c, i);
        let mut w = 0;
        while w < words {
            parts[i][w] ^= v[w] & take;
            w += 1;
        }
        i += 1;
    }
}

/// The sum of parts[i] * x^i.
fn join(p: &Params, parts: &[Row; 8]) -> Row {
    let mut r = [0u64; WORDS];
    let mut i = p.bits;
    while i > 0 {
        i -= 1;
        let mut w = 0;
        while w < WORDS {
            r[w] = times_x(p, r[w]) ^ parts[i][w];
            w += 1;
        }
    }
    r
}

/// The number of the pair i <= j below n.
fn pair(n: usize, i: usize, j: usize) -> usize {
    i * (2 * n + 1 - i) / 2 + j - i
}

/// The sum of P[i, j] * x_i * x_j over the pairs i <= j, in P's order.
fn evaluate_pairs(p: &Params, list: &[u8], x: &[u8]) -> Row {
    let mut outer = [[0u64; WORDS]; 8];
    let mut at = 0;
    let mut i = 0;
    while i < x.len() {
        let mut inner = [[0u64; WORDS]; 8];
        let mut j = i;
        while j < x.len() {
            add_parts(p, &mut inner, &load(p, list, at), x[j]);
            at += 1;
            j += 1;
        }
        add_parts(p, &mut outer, &join(p, &inner), x[i]);
        i += 1;
    }
    join(p, &outer)
}

/// The sum of P[i, j] * x_i * y_j over all i and j.
fn evaluate_mixed(p: &Params, list: &[u8], x: &[u8], y: &[u8]) -> Row {
    let mut outer = [[0u64; WORDS]; 8];
    let mut i = 0;
    while i < x.len() {
        let mut inner = [[0u64; WORDS]; 8];
        let mut j = 0;
        while j < y.len() {
            add_parts(p, &mut inner, &load(p, list, i * y.len() + j), y[j]);
            j += 1;
        }
        add_parts(p, &mut outer, &join(p, &inner), x[i]);
        i += 1;
    }
    join(p, &outer)
}

/// Elements `from` to `to` of a packed vector.
fn unpack(p: &Params, v: &[u8], from: usize, to: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = from;
    while i < to {
        out.push(element(p, v, i));
        i += 1;
    }
    out
}

fn append(a: &mut Vec<u8>, b: &[u8]) {
    let mut i = 0;
    while i < b.len() {
        a.push(b[i]);
        i += 1;
    }
}

/// P1 and P2.
fn expand_map(p: &Params, pk_seed: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; p.p1_len() + p.p2_len()];
    Aes::new(pk_seed).ctr(&mut out);
    out
}

/// The compressed public key and the expanded secret key that belong to a
/// seed of 32 random bytes. The seed itself is the compressed secret key,
/// which `sign` also takes, and `expand_pk` gives the other public key.
pub fn keygen(p: &Params, seed: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if seed.len() != SEED_LEN {
        return None;
    }
    let v = p.v();
    let m = p.m;
    // Column k of the v by m matrix O holds what oil variable k adds to the
    // vinegar ones.
    let o_len = p.v_len() * m;
    let mut hashed = vec![0u8; PK_SEED + o_len];
    sha3::shake256(seed, &mut hashed);
    let o = unpack(p, &hashed[PK_SEED..], 0, v * m);
    let map = expand_map(p, &hashed[..PK_SEED]);
    let p1 = &map[..p.p1_len()];

    // s = P1 O + P2, then P3 = O^T s with its lower half folded into the
    // upper one, then S = s + P1^T O.
    let mut s: Vec<Row> = Vec::new();
    let mut i = 0;
    while i < v * m {
        s.push(load(p, &map[p.p1_len()..], i));
        i += 1;
    }
    i = 0;
    while i < v {
        let mut j = i;
        while j < v {
            let entry = multiples(p, &load(p, p1, pair(v, i, j)));
            let mut k = 0;
            while k < m {
                add_times(p, &mut s[i * m + k], &entry, o[k * v + j]);
                k += 1;
            }
            j += 1;
        }
        i += 1;
    }
    let mut p3 = vec![[0u64; WORDS]; triangle(m)];
    i = 0;
    while i < v {
        let mut j = 0;
        while j < m {
            let entry = multiples(p, &s[i * m + j]);
            let mut k = 0;
            while k < m {
                let at = if k < j { pair(m, k, j) } else { pair(m, j, k) };
                add_times(p, &mut p3[at], &entry, o[k * v + i]);
                k += 1;
            }
            j += 1;
        }
        i += 1;
    }
    i = 0;
    while i < v {
        let mut j = i;
        while j < v {
            let entry = multiples(p, &load(p, p1, pair(v, i, j)));
            let mut k = 0;
            while k < m {
                add_times(p, &mut s[j * m + k], &entry, o[k * v + i]);
                k += 1;
            }
            j += 1;
        }
        i += 1;
    }

    let mut pk = vec![0u8; p.pk_len()];
    i = 0;
    while i < PK_SEED {
        pk[i] = hashed[i];
        i += 1;
    }
    i = 0;
    while i < p3.len() {
        store(p, &p3[i], &mut pk[PK_SEED..], i);
        i += 1;
    }
    let mut sk = Vec::new();
    append(&mut sk, seed);
    append(&mut sk, &hashed[PK_SEED..]);
    append(&mut sk, p1);
    let mut tail = vec![0u8; p.p2_len()];
    i = 0;
    while i < s.len() {
        store(p, &s[i], &mut tail, i);
        i += 1;
    }
    append(&mut sk, &tail);
    Some((pk, sk))
}

/// The expanded form of a compressed public key.
pub fn expand_pk(p: &Params, pk: &[u8]) -> Option<Vec<u8>> {
    if pk.len() != p.pk_len() {
        return None;
    }
    let mut out = expand_map(p, &pk[..PK_SEED]);
    append(&mut out, &pk[PK_SEED..]);
    Some(out)
}

/// Solves m equations in m unknowns. A row holds an equation's coefficients
/// and then its constant, which the solution takes the place of. Takes the
/// same steps for all systems, and returns false if this one is singular.
fn solve(p: &Params, rows: &mut Vec<Row>) -> bool {
    let words = p.words();
    let mut singular = 0u64;
    let mut c = 0;
    while c < p.m {
        // Adds further rows as long as the pivot is 0.
        let mut row = rows[c];
        let mut r = c + 1;
        while r < p.m {
            let take = zero_mask(row_element(p, &row, c));
            let mut w = 0;
            while w < words {
                row[w] ^= rows[r][w] & take;
                w += 1;
            }
            r += 1;
        }
        let pivot = row_element(p, &row, c);
        singular |= zero_mask(pivot);
        let mut scaled = [0u64; WORDS];
        add_times(p, &mut scaled, &multiples(p, &row), inverse(p, pivot));
        rows[c] = scaled;
        let entry = multiples(p, &scaled);
        r = 0;
        while r < p.m {
            if r != c {
                let factor = row_element(p, &rows[r], c);
                add_times(p, &mut rows[r], &entry, factor);
            }
            r += 1;
        }
        c += 1;
    }
    singular == 0
}

/// Signs a message. `sk` is an expanded secret key or a seed, and `salt` has
/// 16 random bytes. Returns None if a length is wrong, or after 255 systems
/// without a solution, which does not happen for a key that `keygen` made.
pub fn sign(p: &Params, sk: &[u8], msg: &[u8], salt: &[u8]) -> Option<Vec<u8>> {
    if salt.len() != SALT_LEN {
        return None;
    }
    if sk.len() == SEED_LEN {
        return match keygen(p, sk) {
            Some((_, expanded)) => sign(p, &expanded, msg, salt),
            None => None,
        };
    }
    if sk.len() != p.sk_len() {
        return None;
    }
    let v = p.v();
    let m = p.m;
    let p1_at = SEED_LEN + p.v_len() * m;
    let o = &sk[SEED_LEN..p1_at];
    let p1 = &sk[p1_at..p1_at + p.p1_len()];
    let s = &sk[p1_at + p.p1_len()..];

    let mut hash = Sponge::shake256();
    hash.absorb(msg);
    hash.absorb(salt);
    let mut secret = hash;
    secret.absorb(&sk[..SEED_LEN]);
    let mut packed = vec![0u8; p.m_len()];
    hash.squeeze(&mut packed);
    let target = load(p, &packed, 0);

    let mut counter = 0u8;
    while counter < 255 {
        let mut hash = secret;
        hash.absorb(&[counter]);
        counter += 1;
        let mut packed = vec![0u8; p.v_len()];
        hash.squeeze(&mut packed);
        let vinegar = unpack(p, &packed, 0, v);

        // With the vinegar fixed, the equations are linear in the oil:
        // column k is the sum of vinegar[i] * S[i, k].
        let mut constant = evaluate_pairs(p, p1, &vinegar);
        let mut w = 0;
        while w < WORDS {
            constant[w] ^= target[w];
            w += 1;
        }
        let mut rows = vec![[0u64; WORDS]; m];
        let mut k = 0;
        while k <= m {
            let mut column = constant;
            if k < m {
                let mut parts = [[0u64; WORDS]; 8];
                let mut i = 0;
                while i < v {
                    add_parts(p, &mut parts, &load(p, s, i * m + k), vinegar[i]);
                    i += 1;
                }
                column = join(p, &parts);
            }
            let mut r = 0;
            while r < m {
                set_element(p, &mut rows[r], k, row_element(p, &column, r));
                r += 1;
            }
            k += 1;
        }
        if !solve(p, &mut rows) {
            continue;
        }

        let mut x = vinegar;
        k = 0;
        while k < m {
            let oil = row_element(p, &rows[k], m);
            let mut i = 0;
            while i < v {
                x[i] ^= mul(p, element(p, o, k * v + i), oil);
                i += 1;
            }
            x.push(oil);
            k += 1;
        }
        let mut sig = Vec::new();
        let mut i = 0;
        while i < x.len() {
            if p.bits == 8 {
                sig.push(x[i]);
                i += 1;
            } else {
                sig.push(x[i] | (x[i + 1] << 4));
                i += 2;
            }
        }
        append(&mut sig, salt);
        return Some(sig);
    }
    None
}

/// Checks a signature under a compressed or an expanded public key, told
/// apart by their length.
pub fn verify(p: &Params, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != p.sig_len() {
        return false;
    }
    if pk.len() == p.pk_len() {
        return match expand_pk(p, pk) {
            Some(expanded) => verify(p, &expanded, msg, sig),
            None => false,
        };
    }
    if pk.len() != p.expanded_pk_len() {
        return false;
    }
    let salt_at = p.sig_len() - SALT_LEN;
    let vinegar = unpack(p, sig, 0, p.v());
    let oil = unpack(p, sig, p.v(), p.n);
    let p2 = &pk[p.p1_len()..];
    let a = evaluate_pairs(p, pk, &vinegar);
    let b = evaluate_mixed(p, p2, &vinegar, &oil);
    let c = evaluate_pairs(p, &p2[p.p2_len()..], &oil);

    let mut hash = Sponge::shake256();
    hash.absorb(msg);
    hash.absorb(&sig[salt_at..]);
    let mut packed = vec![0u8; p.m_len()];
    hash.squeeze(&mut packed);
    let target = load(p, &packed, 0);
    let mut diff = 0u64;
    let mut w = 0;
    while w < WORDS {
        diff |= a[w] ^ b[w] ^ c[w] ^ target[w];
        w += 1;
    }
    diff == 0
}
