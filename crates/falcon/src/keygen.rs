// Falcon key generation: short f and g, then F and G with
// f G - g F = q mod x^n + 1.
//
// This follows keygen.c of the reference implementation (see
// ../LICENSE-falcon), so that equal seeds give equal keys. The integers are
// kept differently, with a varying number of limbs in place of residues
// modulo many primes.
//
// This is NOT constant time: the length of the integers and the number of
// steps depend on the key.

use crate::fpr;
use crate::fpr::Fpr;
use sha3::Sponge;

// ----------------------------------------------------------------- mod q

const Q: u32 = 12289;

/// a mod q, for a below 2q.
fn once(a: u32) -> u32 {
    let r = a.wrapping_sub(Q);
    r.wrapping_add(Q & (r >> 31).wrapping_neg())
}

/// a * b mod q, for a and b below q, without a division.
fn mul_q(a: u32, b: u32) -> u32 {
    let x = (a * b) as u64;
    // The factor is 2^40 / q, so the quotient is at most one too small.
    once((x - ((x * 89471204) >> 40) * Q as u64) as u32)
}

fn pow_q(a: u32, e: u32) -> u32 {
    let mut r = 1;
    let mut i = 14;
    while i > 0 {
        i -= 1;
        r = mul_q(r, r);
        if (e >> i as u32) & 1 == 1 {
            r = mul_q(r, a);
        }
    }
    r
}

/// w^k, where w is a root of x^n + 1 and k is i with its bits reversed.
/// 11 generates the units mod q.
fn zetas(n: usize) -> Vec<u32> {
    let w = pow_q(11, (Q - 1) / (2 * n as u32));
    let mut z = vec![0u32; n];
    let mut i = 0;
    while i < n {
        let mut k = 0;
        let mut bit = 1;
        while bit < n {
            k = 2 * k + ((i & bit) != 0) as u32;
            bit *= 2;
        }
        z[i] = pow_q(w, k);
        i += 1;
    }
    z
}

fn ntt(a: &mut [u32], z: &[u32]) {
    let n = a.len();
    let mut k = 1;
    let mut len = n / 2;
    while len > 0 {
        let mut start = 0;
        while start < n {
            let mut j = start;
            while j < start + len {
                let t = mul_q(z[k], a[j + len]);
                a[j + len] = once(a[j] + Q - t);
                a[j] = once(a[j] + t);
                j += 1;
            }
            k += 1;
            start += 2 * len;
        }
        len /= 2;
    }
}

fn inverse_ntt(a: &mut [u32], z: &[u32]) {
    let n = a.len();
    let mut k = n;
    let mut len = 1;
    while len < n {
        let mut start = 0;
        while start < n {
            k -= 1;
            let mut j = start;
            while j < start + len {
                let t = a[j];
                a[j] = once(t + a[j + len]);
                a[j + len] = mul_q(z[k], once(a[j + len] + Q - t));
                j += 1;
            }
            start += 2 * len;
        }
        len *= 2;
    }
    let scale = pow_q(n as u32, Q - 2);
    let mut i = 0;
    while i < n {
        a[i] = mul_q(a[i], scale);
        i += 1;
    }
}

fn to_ntt(a: &[i32], z: &[u32]) -> Vec<u32> {
    let mut r = vec![0u32; a.len()];
    let mut i = 0;
    while i < a.len() {
        r[i] = (a[i] + (Q as i32 & (a[i] >> 31))) as u32;
        i += 1;
    }
    ntt(&mut r, z);
    r
}

/// a * b / c mod q and x^n + 1, or None if c has no inverse.
pub fn divide(a: &[i32], b: &[i32], c: &[i32]) -> Option<Vec<u32>> {
    let z = zetas(a.len());
    let mut r = to_ntt(a, &z);
    let b = to_ntt(b, &z);
    let c = to_ntt(c, &z);
    let mut ok = true;
    let mut i = 0;
    while i < r.len() {
        ok = ok & (c[i] != 0);
        r[i] = mul_q(mul_q(r[i], b[i]), pow_q(c[i], Q - 2));
        i += 1;
    }
    if !ok {
        return None;
    }
    inverse_ntt(&mut r, &z);
    Some(r)
}

// --------------------------------------------------------- large integers
//
// In two's complement, with 32-bit limbs and the lowest first.

/// All ones if a is negative, else 0.
fn sign(a: &[u32]) -> u32 {
    (a[a.len() - 1] >> 31).wrapping_neg()
}

fn is_zero(a: &[u32]) -> bool {
    let mut i = 0;
    while i < a.len() {
        if a[i] != 0 {
            return false;
        }
        i += 1;
    }
    true
}

/// a += b, for the same length.
fn add_to(a: &mut [u32], b: &[u32]) {
    let mut carry = 0u64;
    let mut i = 0;
    while i < a.len() {
        carry += a[i] as u64 + b[i] as u64;
        a[i] = carry as u32;
        carry >>= 32;
        i += 1;
    }
}

/// a -= b * 2^s, modulo the length of a.
fn sub_shifted(a: &mut [u32], b: &[u32], s: usize) {
    let mut borrow = 0u64;
    let mut below = 0u32;
    let mut i = s / 32;
    let bits = (s % 32) as u32;
    let mut j = 0;
    while i < a.len() {
        let limb = if j < b.len() { b[j] } else { sign(b) };
        let x = (((limb as u64) << 32 | below as u64) << bits) >> 32;
        let r = (a[i] as u64).wrapping_sub(x as u32 as u64).wrapping_sub(borrow);
        a[i] = r as u32;
        borrow = r >> 63;
        below = limb;
        i += 1;
        j += 1;
    }
}

/// a /= 2, rounding down.
fn halve(a: &mut [u32]) {
    let top = sign(a) << 31;
    let mut i = 0;
    while i + 1 < a.len() {
        a[i] = (a[i] >> 1) | (a[i + 1] << 31);
        i += 1;
    }
    a[i] = (a[i] >> 1) | top;
}

/// Bits of a without its sign.
fn bit_length(a: &[u32]) -> usize {
    let s = sign(a);
    let mut i = a.len();
    while i > 0 {
        i -= 1;
        let mut x = a[i] ^ s;
        if x != 0 {
            let mut bits = 0;
            while x > 0 {
                x >>= 1;
                bits += 1;
            }
            return 32 * i + bits;
        }
    }
    0
}

/// a / 2^s, rounded down, modulo 2^64.
fn shifted_word(a: &[u32], s: usize) -> i64 {
    let mut r = 0u64;
    let bits = (s % 32) as u32;
    let mut j = 0;
    while j < 3 {
        let i = s / 32 + j;
        let limb = if i < a.len() { a[i] } else { sign(a) } as u64;
        if j == 0 {
            r = limb >> bits;
        } else if 32 * j as u32 - bits < 64 {
            r |= limb << (32 * j as u32 - bits);
        }
        j += 1;
    }
    r as i64
}

/// r += a * b, or r -= a * b, for a and b that are not negative.
fn add_product(r: &mut [u32], a: &[u32], b: &[u32], minus: bool) {
    let mut i = 0;
    while i < a.len() {
        let x = a[i] as u64;
        if x != 0 {
            let mut carry = 0u64;
            let mut j = 0;
            while i + j < r.len() && (j < b.len() || carry != 0) {
                let y = if j < b.len() { b[j] as u64 } else { 0 };
                if minus {
                    let t = x * y + carry;
                    let (low, borrow) = r[i + j].overflowing_sub(t as u32);
                    r[i + j] = low;
                    carry = (t >> 32) + borrow as u64;
                } else {
                    let t = x * y + r[i + j] as u64 + carry;
                    r[i + j] = t as u32;
                    carry = t >> 32;
                }
                j += 1;
            }
        }
        i += 1;
    }
}

/// u and v with a u - b v = 1, for positive odd a and b. None if they have a
/// common divisor. Binary extended Euclid.
fn bezout(a: &[u32], b: &[u32]) -> Option<(Vec<u32>, Vec<u32>)> {
    let len = if a.len() > b.len() { a.len() } else { b.len() } + 1;
    let mut a = a.to_vec();
    a.resize(len, 0);
    let mut b = b.to_vec();
    b.resize(len, 0);
    // x = a u0 - b v0 and y = a u1 - b v1, from here on.
    let mut x = a.clone();
    let mut u0 = vec![0u32; len];
    let mut v0 = vec![0u32; len];
    u0[0] = 1;
    let mut y = b.clone();
    let mut u1 = b.clone();
    let mut v1 = a.clone();
    v1[0] -= 1;
    loop {
        while x[0] & 1 == 0 {
            halve_row(&mut x, &mut u0, &mut v0, &a, &b);
        }
        while y[0] & 1 == 0 {
            halve_row(&mut y, &mut u1, &mut v1, &a, &b);
        }
        // Both are odd. Subtract the smaller from the larger.
        sub_shifted(&mut x, &y, 0);
        if is_zero(&x) {
            break;
        }
        if sign(&x) == 0 {
            sub_row(&mut u0, &mut v0, &u1, &v1, &a, &b);
        } else {
            add_to(&mut x, &y);
            sub_shifted(&mut y, &x, 0);
            sub_row(&mut u1, &mut v1, &u0, &v0, &a, &b);
        }
    }
    y[0] ^= 1;
    if is_zero(&y) {
        Some((u1, v1))
    } else {
        None
    }
}

/// Halves an even x = a u - b v, where a and b are odd.
fn halve_row(x: &mut [u32], u: &mut [u32], v: &mut [u32], a: &[u32], b: &[u32]) {
    halve(x);
    // u and v are both even or both odd.
    if u[0] & 1 == 1 {
        add_to(u, b);
        add_to(v, a);
    }
    halve(u);
    halve(v);
}

/// (u, v) -= (u2, v2), then back to where neither is negative.
fn sub_row(u: &mut [u32], v: &mut [u32], u2: &[u32], v2: &[u32], a: &[u32], b: &[u32]) {
    sub_shifted(u, u2, 0);
    sub_shifted(v, v2, 0);
    if sign(u) != 0 || sign(v) != 0 {
        add_to(u, b);
        add_to(v, a);
    }
}

// ------------------------------------------- polynomials over the integers

/// A polynomial mod x^n + 1 whose coefficients have `len` limbs each.
struct Poly {
    n: usize,
    len: usize,
    limbs: Vec<u32>,
}

impl Poly {
    fn zero(n: usize, len: usize) -> Poly {
        Poly { n, len, limbs: vec![0; n * len] }
    }

    fn from_small(f: &[i64]) -> Poly {
        let mut r = Poly::zero(f.len(), 2);
        let mut i = 0;
        while i < f.len() {
            r.limbs[2 * i] = f[i] as u32;
            r.limbs[2 * i + 1] = (f[i] >> 32) as u32;
            i += 1;
        }
        r.resized(0)
    }

    fn at(&self, i: usize) -> &[u32] {
        &self.limbs[i * self.len..(i + 1) * self.len]
    }

    fn at_mut(&mut self, i: usize) -> &mut [u32] {
        &mut self.limbs[i * self.len..(i + 1) * self.len]
    }

    /// Bits of the largest coefficient, without its sign.
    fn bits(&self) -> usize {
        let mut most = 0;
        let mut i = 0;
        while i < self.n {
            let b = bit_length(self.at(i));
            if b > most {
                most = b;
            }
            i += 1;
        }
        most
    }

    /// The same with as few limbs as will do, but at least `min`.
    fn resized(&self, min: usize) -> Poly {
        let need = self.bits() / 32 + 1;
        let len = if need > min { need } else { min };
        let mut r = Poly::zero(self.n, len);
        let mut i = 0;
        while i < self.n {
            let from = self.at(i);
            let fill = sign(from);
            let to = r.at_mut(i);
            let mut j = 0;
            while j < len {
                to[j] = if j < from.len() { from[j] } else { fill };
                j += 1;
            }
            i += 1;
        }
        r
    }

    /// The sizes of the coefficients, and which are negative.
    fn split_signs(&self) -> (Poly, Vec<bool>) {
        let mut sizes = Poly::zero(self.n, self.len);
        let mut signs = Vec::new();
        let mut i = 0;
        while i < self.n {
            signs.push(sign(self.at(i)) != 0);
            if signs[i] {
                sub_shifted(sizes.at_mut(i), self.at(i), 0);
            } else {
                add_to(sizes.at_mut(i), self.at(i));
            }
            i += 1;
        }
        (sizes, signs)
    }

    fn times(&self, b: &Poly) -> Poly {
        let n = self.n;
        // One more limb for the sum of n products and the sign.
        let mut r = Poly::zero(n, self.len + b.len + 1);
        let (a, a_minus) = self.split_signs();
        let (b, b_minus) = b.split_signs();
        let mut i = 0;
        while i < n {
            if !is_zero(a.at(i)) {
                let mut j = 0;
                while j < n {
                    let wraps = i + j >= n;
                    let k = if wraps { i + j - n } else { i + j };
                    let minus = (a_minus[i] != b_minus[j]) != wraps;
                    add_product(r.at_mut(k), a.at(i), b.at(j), minus);
                    j += 1;
                }
            }
            i += 1;
        }
        r.resized(0)
    }

    /// The coefficients of even places, or those of odd ones.
    fn half(&self, odd: usize) -> Poly {
        let mut r = Poly::zero(self.n / 2, self.len);
        let mut i = 0;
        while i < r.n {
            r.at_mut(i).copy_from_slice(self.at(2 * i + odd));
            i += 1;
        }
        r
    }

    /// N with N(x^2) = f(x) f(-x), for this f.
    fn field_norm(&self) -> Poly {
        let even = self.half(0);
        let odd = self.half(1);
        let even2 = even.times(&even);
        let odd2 = odd.times(&odd);
        let len = if even2.len > odd2.len { even2.len } else { odd2.len } + 1;
        let mut r = even2.resized(len);
        // r -= x odd^2
        let mut i = 0;
        while i + 1 < r.n {
            sub_shifted(r.at_mut(i + 1), odd2.at(i), 0);
            i += 1;
        }
        let last = odd2.resized(len);
        add_to(r.at_mut(0), last.at(i));
        r.resized(0)
    }

    /// f(x^2) * g(-x), for this f.
    fn lift(&self, g: &Poly) -> Poly {
        let mut wide = Poly::zero(g.n, self.len);
        let mut i = 0;
        while i < self.n {
            wide.at_mut(2 * i).copy_from_slice(self.at(i));
            i += 1;
        }
        let mut flipped = g.resized(g.len + 1);
        i = 1;
        while i < g.n {
            let c = g.at(i);
            let place = flipped.at_mut(i);
            let mut j = 0;
            while j < place.len() {
                place[j] = 0;
                j += 1;
            }
            sub_shifted(place, c, 0);
            i += 2;
        }
        wide.times(&flipped)
    }

    /// The low bits of each coefficient, the last of them taken as a sign.
    fn wrapped(&self, bits: usize) -> Poly {
        let mut r = self.resized((bits - 1) / 32 + 1);
        let top = (bits - 1) / 32;
        let spare = (31 - (bits - 1) % 32) as u32;
        let mut i = 0;
        while i < r.n {
            let a = r.at_mut(i);
            a[top] = ((a[top] << spare) as i32 >> spare) as u32;
            let fill = sign(&a[..top + 1]);
            let mut j = top + 1;
            while j < a.len() {
                a[j] = fill;
                j += 1;
            }
            i += 1;
        }
        r.resized(0)
    }

    /// The transform of f / 2^(31 skip), from `count` words of 31 bits. The
    /// words are added up from the lowest, which decides how they round.
    fn transform(&self, skip: usize, count: usize) -> Vec<Fpr> {
        let mut r = vec![fpr::ZERO; self.n];
        let mut i = 0;
        while i < self.n {
            let minus = sign(self.at(i)) != 0;
            let mut carry = minus as i64;
            let mut j = 0;
            while j < count {
                let mut w = shifted_word(self.at(i), 31 * (skip + j)) & 0x7fffffff;
                if minus {
                    w ^= 0x7fffffff;
                }
                w += carry;
                carry = w >> 31;
                w &= 0x7fffffff;
                let x = fpr::of(if minus { -w } else { w });
                r[i] = fpr::add(r[i], fpr::scale(x, 31 * j as i32));
                j += 1;
            }
            i += 1;
        }
        fpr::fft(&mut r);
        r
    }
}

fn larger(a: usize, b: usize) -> usize {
    if a > b {
        a
    } else {
        b
    }
}

// Level l works with polynomials of n / 2^l coefficients.

/// The words of 31 bits for f and g, or a reduced F and G, at each level.
const SHORT: [usize; 10] = [1, 1, 2, 2, 4, 7, 14, 27, 53, 106];
/// Those for F and G before their reduction.
const LONG: [usize; 10] = [2, 2, 5, 7, 12, 21, 40, 78, 157, 308];
/// The usual bits of f and g at each level, and six standard deviations.
const USUAL: [usize; 10] = [4, 11, 24, 50, 102, 202, 401, 794, 1577, 3138];
const SPREAD: [usize; 10] = [0, 6, 6, 6, 6, 12, 24, 30, 48, 78];

/// Subtracts the multiple of (f, g) from (F, G) that makes it shortest.
///
/// Levels 0 and 1 take one step, and the others take off 25 bits at a time.
/// Now and then rounding errors grow from step to step until a quotient no
/// longer fits in 32 bits. The reference gives such a key up and draws
/// another, so which key a seed gives depends on the sizes of the steps and
/// on the order of the operations, and both are those of the reference.
fn reduce(f: &Poly, g: &Poly, big_f: Poly, big_g: Poly, level: usize) -> Option<(Poly, Poly)> {
    let mut words = LONG[level];
    let mut big_f = big_f.wrapped(31 * words);
    let mut big_g = big_g.wrapped(31 * words);
    let count = if SHORT[level] > 10 { 10 } else { SHORT[level] };
    let skip = SHORT[level] - count;
    let fa = f.transform(skip, count);
    let ga = g.transform(skip, count);
    // 1 / (f adj(f) + g adj(g))
    let mut scale = fa.clone();
    fpr::poly_norm(&mut scale);
    let mut t = ga.clone();
    fpr::poly_norm(&mut t);
    fpr::poly_add(&mut scale, &t);
    let mut i = 0;
    while i < f.n / 2 {
        scale[i] = fpr::inv(scale[i]);
        i += 1;
    }
    let limit = if level < 2 { fpr::of(1 << 62) } else { fpr::of(0x7fffffff) };
    // F and G have at most this many bits.
    let mut bits = 31 * words;
    let mut shift = if level < 2 { 0 } else { bits + SPREAD[level] - USUAL[level] };
    loop {
        let count = if words > 10 { 10 } else { words };
        let big_skip = words - count;
        let mut k = big_f.transform(big_skip, count);
        fpr::poly_mul_adj(&mut k, &fa);
        let mut t = big_g.transform(big_skip, count);
        fpr::poly_mul_adj(&mut t, &ga);
        fpr::poly_add(&mut k, &t);
        fpr::poly_mul_real(&mut k, &scale);
        fpr::ifft(&mut k);
        let power = 31 * big_skip as i32 - 31 * skip as i32 - shift as i32;
        let mut quotient = vec![0i64; f.n];
        i = 0;
        while i < f.n {
            let x = fpr::scale(k[i], power);
            // Without their signs, numbers compare as their forms do.
            if x & (u64::MAX >> 1) >= limit {
                return None;
            }
            quotient[i] = fpr::rint(x);
            i += 1;
        }
        let left = shift + USUAL[level] + SPREAD[level] + 10;
        if left < bits {
            bits = left;
            if 31 * words >= bits + 31 {
                words -= 1;
            }
        }
        let q = Poly::from_small(&quotient);
        big_f = sub_multiple(&big_f, &q, f, shift).wrapped(31 * words);
        big_g = sub_multiple(&big_g, &q, g, shift).wrapped(31 * words);
        if shift == 0 {
            break;
        }
        shift = if shift > 25 { shift - 25 } else { 0 };
    }
    let end = 31 * SHORT[level];
    Some((big_f.wrapped(end), big_g.wrapped(end)))
}

/// a - q b 2^shift
fn sub_multiple(a: &Poly, q: &Poly, b: &Poly, shift: usize) -> Poly {
    let m = q.times(b);
    let mut r = a.resized(larger(a.len, m.len + shift / 32 + 1) + 1);
    let mut i = 0;
    while i < r.n {
        sub_shifted(r.at_mut(i), m.at(i), shift);
        i += 1;
    }
    r.resized(0)
}

/// F and G with f G - g F = q, reduced by (f, g). If a reduction went wrong,
/// they can be other polynomials.
fn solve(f: &Poly, g: &Poly, level: usize) -> Option<(Poly, Poly)> {
    if f.n == 1 {
        let (u, v) = match bezout(f.at(0), g.at(0)) {
            Some(uv) => uv,
            None => return None,
        };
        let mut big_f = Poly::zero(1, v.len() + 1);
        let mut big_g = Poly::zero(1, u.len() + 1);
        add_product(&mut big_f.limbs, &v, &[Q], false);
        add_product(&mut big_g.limbs, &u, &[Q], false);
        return Some((big_f.resized(0), big_g.resized(0)));
    }
    match solve(&f.field_norm(), &g.field_norm(), level + 1) {
        Some((big_f, big_g)) => reduce(f, g, big_f.lift(g), big_g.lift(f), level),
        None => None,
    }
}

/// The same for the f and g of a key. None if there are no F and G with
/// coefficients of one byte, or if the reference doesn't find them.
fn solve_key(f: &[i32], g: &[i32]) -> Option<(Vec<i32>, Vec<i32>)> {
    let (big_f, big_g) = match solve(&from_key(f), &from_key(g), 0) {
        Some(x) => x,
        None => return None,
    };
    match (to_small(&big_f), to_small(&big_g)) {
        (Some(big_f), Some(big_g)) => {
            if is_solution(f, g, &big_f, &big_g) {
                Some((big_f, big_g))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn from_key(f: &[i32]) -> Poly {
    let mut wide = vec![0i64; f.len()];
    let mut i = 0;
    while i < f.len() {
        wide[i] = f[i] as i64;
        i += 1;
    }
    Poly::from_small(&wide)
}

/// Whether f G - g F = q. No sum exceeds 2^11 * 2^7 * 2^7.
pub fn is_solution(f: &[i32], g: &[i32], big_f: &[i32], big_g: &[i32]) -> bool {
    let n = f.len();
    let mut sums = vec![0i32; n];
    sums[0] = -(Q as i32);
    let mut i = 0;
    while i < n {
        let mut j = 0;
        while j < n {
            let x = f[i] * big_g[j] - g[i] * big_f[j];
            if i + j < n {
                sums[i + j] += x;
            } else {
                sums[i + j - n] -= x;
            }
            j += 1;
        }
        i += 1;
    }
    let mut bad = 0;
    i = 0;
    while i < n {
        bad |= sums[i];
        i += 1;
    }
    bad == 0
}

// --------------------------------------------------------------- sampling

/// Element 0 is 2^63 times the chance of 0 for a Gaussian of deviation
/// 1.17 * sqrt(q / 2048), and element k that of a size above k for others.
const GAUSS: [u64; 27] = [
    1283868770400643928,
    6416574995475331444,
    4078260278032692663,
    2353523259288686585,
    1227179971273316331,
    575931623374121527,
    242543240509105209,
    91437049221049666,
    30799446349977173,
    9255276791179340,
    2478152334826140,
    590642893610164,
    125206034929641,
    23590435911403,
    3948334035941,
    586753615614,
    77391054539,
    9056793210,
    940121950,
    86539696,
    7062824,
    510971,
    32764,
    1862,
    94,
    4,
    0,
];

fn random_word(xof: &mut Sponge) -> u64 {
    let mut b = [0u8; 8];
    xof.squeeze(&mut b);
    let mut w = 0u64;
    let mut i = 0;
    while i < 8 {
        w |= (b[i] as u64) << (8 * i) as u32;
        i += 1;
    }
    w
}

fn gaussian(xof: &mut Sponge, n: usize) -> i32 {
    let mut sum = 0i32;
    let mut i = 0;
    // The sum of two has the deviation that n = 512 needs.
    while i < 1024 / n {
        let r = random_word(xof);
        let minus = (r >> 63) as i32;
        // 1 once the size is settled.
        let mut found = ((r & (u64::MAX >> 1)).wrapping_sub(GAUSS[0]) >> 63) as i32;
        let r = random_word(xof) & (u64::MAX >> 1);
        let mut v = 0i32;
        let mut k = 1;
        while k < 27 {
            let t = (r.wrapping_sub(GAUSS[k]) >> 63) as i32 ^ 1;
            v |= k as i32 & -(t & (found ^ 1));
            found |= t;
            k += 1;
        }
        sum += (v ^ -minus) + minus;
        i += 1;
    }
    sum
}

/// A short polynomial whose coefficients have an odd sum.
fn gaussian_poly(xof: &mut Sponge, n: usize) -> Vec<i32> {
    let mut f = vec![0i32; n];
    let mut sum = 0;
    let mut i = 0;
    while i < n {
        let s = gaussian(xof, n);
        if s < -127 || s > 127 || (i == n - 1 && (sum + s) & 1 == 0) {
            continue;
        }
        sum += s;
        f[i] = s;
        i += 1;
    }
    f
}

/// Whether (f, g) and its orthogonalized counterpart are short enough, with
/// coefficients below `limit`.
fn acceptable(f: &[i32], g: &[i32], limit: i32) -> bool {
    let n = f.len();
    let mut norm = 0;
    let mut rf = vec![0u64; n];
    let mut rg = vec![0u64; n];
    let mut i = 0;
    while i < n {
        if f[i] >= limit || f[i] <= -limit || g[i] >= limit || g[i] <= -limit {
            return false;
        }
        norm += f[i] * f[i] + g[i] * g[i];
        rf[i] = fpr::of(f[i] as i64);
        rg[i] = fpr::of(g[i] as i64);
        i += 1;
    }
    // (1.17)^2 q = 16822.4
    if norm >= 16823 {
        return false;
    }
    fpr::fft(&mut rf);
    fpr::fft(&mut rg);
    let h = n / 2;
    let mut scale = vec![0u64; h];
    i = 0;
    while i < h {
        let a = fpr::add(fpr::sqr(rf[i]), fpr::sqr(rf[i + h]));
        let b = fpr::add(fpr::sqr(rg[i]), fpr::sqr(rg[i + h]));
        scale[i] = fpr::inv(fpr::add(a, b));
        rf[i + h] = fpr::neg(rf[i + h]);
        rg[i + h] = fpr::neg(rg[i + h]);
        i += 1;
    }
    fpr::mul_const(&mut rf, fpr::Q);
    fpr::mul_const(&mut rg, fpr::Q);
    fpr::poly_mul_real(&mut rf, &scale);
    fpr::poly_mul_real(&mut rg, &scale);
    fpr::ifft(&mut rf);
    fpr::ifft(&mut rg);
    let mut sum = fpr::ZERO;
    i = 0;
    while i < n {
        sum = fpr::add(sum, fpr::sqr(rf[i]));
        sum = fpr::add(sum, fpr::sqr(rg[i]));
        i += 1;
    }
    // Both are positive, so their forms compare as they do. This is
    // 1.17^2 q again.
    sum < 4670353323383631276
}

/// The coefficients, if none is above 127 in size.
fn to_small(f: &Poly) -> Option<Vec<i32>> {
    let mut r = Vec::new();
    let mut i = 0;
    while i < f.n {
        let c = shifted_word(f.at(i), 0);
        if f.len > 2 || c < -127 || c > 127 {
            return None;
        }
        r.push(c as i32);
        i += 1;
    }
    Some(r)
}

pub struct Key {
    pub f: Vec<i32>,
    pub g: Vec<i32>,
    pub big_f: Vec<i32>,
    pub h: Vec<u32>,
}

/// Makes a key of degree n, with coefficients of f and g below `limit`.
pub fn keygen(n: usize, limit: i32, seed: &[u8]) -> Key {
    let mut xof = Sponge::shake256();
    xof.absorb(seed);
    let mut one = vec![0i32; n];
    one[0] = 1;
    loop {
        let f = gaussian_poly(&mut xof, n);
        let g = gaussian_poly(&mut xof, n);
        if !acceptable(&f, &g, limit) {
            continue;
        }
        let h = match divide(&g, &one, &f) {
            Some(h) => h,
            None => continue,
        };
        if let Some((big_f, _)) = solve_key(&f, &g) {
            return Key { f, g, big_f, h };
        }
    }
}
