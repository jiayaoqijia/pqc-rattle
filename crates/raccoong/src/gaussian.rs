// The rounded Gaussian sampler of Raccoon-G.
//
// Follows gaussian.c of libdogecoin (MIT, in ../LICENSE-libdogecoin), which
// ports thrc_gauss.py of p-11/lattice-hd-wallets: Marsaglia's polar method on
// 64-bit inputs from SHAKE256, in floating-point numbers of 256 bits
// (MPFR, or mpmath in Python). A pair x0, x1 with 0 < s < 1 for
// s = x0^2 + x1^2 gives x * sqrt(-2 (sigma^2 - 1/12) ln(s) / s) for x = x0
// and x = x1, each rounded to the nearest integer.
//
// Here the same is computed with integers, in a fixed number of steps, since
// MPFR's time depends on its input. The result is off by less than 2^-115
// before the last rounding, and by less than 2^-165 unless s is within 2^-24
// of 1. So a sample differs from the reference only if the exact value is
// that close to a half, which happens less than once in 2^160 samples.
//
// A pair outside of the circle is drawn again, as the format requires. This
// says nothing about the samples that are kept. (The reference gives up after
// 512 pairs. About 402 of those are good, and 128 are enough.)
//
// Some shifts of 64-bit words are by secret amounts. Those take the same time
// on 64-bit processors, but maybe not on small 32-bit ones.

use sha3::Sponge;

const N: usize = 256;

/// A number below 2^32 with 224 bits after the point: 32 bits per word, the
/// lowest first.
type Fixed = [u64; 8];

const LOW: u64 = 0xffffffff;
const ONE: Fixed = [0, 0, 0, 0, 0, 0, 0, 1];

/// Terms of the series for the logarithm. What is left is below 2^-228.
const TERMS: usize = 70;

/// Steps of Newton's method for 1 / d and 1 / sqrt(c), from the guesses below.
const INVERSE_STEPS: usize = 6;
const ROOT_STEPS: usize = 7;

fn add(a: &Fixed, b: &Fixed) -> Fixed {
    let mut r = [0u64; 8];
    let mut carry = 0;
    let mut i = 0;
    while i < 8 {
        let x = a[i] + b[i] + carry;
        r[i] = x & LOW;
        carry = x >> 32;
        i += 1;
    }
    r
}

/// a - b, for b <= a.
fn sub(a: &Fixed, b: &Fixed) -> Fixed {
    let mut r = [0u64; 8];
    let mut borrow = 0;
    let mut i = 0;
    while i < 8 {
        let x = (a[i] + LOW + 1) - b[i] - borrow;
        r[i] = x & LOW;
        borrow = 1 - (x >> 32);
        i += 1;
    }
    r
}

/// a * b, rounded down. The product is below 2^32.
fn mul(a: &Fixed, b: &Fixed) -> Fixed {
    let mut wide = [0u64; 16];
    let mut i = 0;
    while i < 8 {
        let mut carry = 0;
        let mut j = 0;
        while j < 8 {
            let x = a[i] * b[j] + wide[i + j] + carry;
            wide[i + j] = x & LOW;
            carry = x >> 32;
            j += 1;
        }
        wide[i + 8] = carry;
        i += 1;
    }
    let mut r = [0u64; 8];
    i = 0;
    while i < 8 {
        r[i] = wide[i + 7];
        i += 1;
    }
    r
}

/// a * k for a small k.
fn times(a: &Fixed, k: u64) -> Fixed {
    let mut r = [0u64; 8];
    let mut carry = 0;
    let mut i = 0;
    while i < 8 {
        let x = a[i] * k + carry;
        r[i] = x & LOW;
        carry = x >> 32;
        i += 1;
    }
    r
}

/// a / k for a small k. Only for public numbers.
fn divide(a: &Fixed, k: u64) -> Fixed {
    let mut r = [0u64; 8];
    let mut rest = 0;
    let mut i = 8;
    while i > 0 {
        i -= 1;
        let x = (rest << 32) | a[i];
        r[i] = x / k;
        rest = x % k;
    }
    r
}

/// b if the mask is all ones, a if it is 0.
fn select(a: &Fixed, b: &Fixed, mask: u64) -> Fixed {
    let mut r = [0u64; 8];
    let mut i = 0;
    while i < 8 {
        r[i] = a[i] ^ ((a[i] ^ b[i]) & mask);
        i += 1;
    }
    r
}

/// a with its words shifted up by `bits`, at most 128, without the ones on
/// top that fall out.
fn shift_up(a: &Fixed, bits: usize) -> Fixed {
    let words = bits / 32;
    let rest = (bits % 32) as u32;
    let mut r = [0u64; 8];
    let mut i = words;
    while i < 8 {
        let below = if i > words { a[i - words - 1] } else { 0 };
        r[i] = (((a[i - words] << 32) | below) >> (32 - rest)) & LOW;
        i += 1;
    }
    r
}

/// All ones if the highest `bits` bits of a are 0, else 0.
fn top_is_zero(a: &Fixed, bits: usize) -> u64 {
    let mut any = 0;
    let mut i = 0;
    while i < bits / 32 {
        any |= a[7 - i];
        i += 1;
    }
    if bits % 32 != 0 {
        any |= a[7 - i] >> (32 - bits % 32) as u32;
    }
    // any is below 2^32.
    (any.wrapping_sub(1) >> 63).wrapping_neg()
}

/// Shifts a up as far as its top bits are 0, by multiples of `unit`, which is
/// 1 or 2. Returns by how much, up to 256 - unit.
fn normalize(a: &Fixed, unit: usize) -> (Fixed, u64) {
    let mut r = *a;
    let mut count = 0;
    let mut bits = 128;
    while bits >= unit {
        let up = top_is_zero(&r, bits);
        r = select(&r, &shift_up(&r, bits), up);
        count += bits as u64 & up;
        bits /= 2;
    }
    (r, count)
}

/// 1 / d for d from 1 to 2.
fn inverse(d: &Fixed) -> Fixed {
    // 1.457 - d / 2 is off by less than 0.043. Every step squares the
    // relative error.
    let two = add(&ONE, &ONE);
    let guess: Fixed = [0, 0, 0, 0, 0, 0, 1962815357, 1];
    let mut r = sub(&guess, &half(d));
    let mut i = 0;
    while i < INVERSE_STEPS {
        r = mul(&r, &sub(&two, &mul(d, &r)));
        i += 1;
    }
    r
}

fn half(a: &Fixed) -> Fixed {
    let mut r = [0u64; 8];
    let mut i = 0;
    while i < 8 {
        let above = if i < 7 { a[i + 1] } else { 0 };
        r[i] = (a[i] >> 1) | ((above & 1) << 31);
        i += 1;
    }
    r
}

/// The square root of c, which is from 1/4 to 1.
fn root(c: &Fixed) -> Fixed {
    // 2.207 - 4/3 c is off by less than 0.127 from 1 / sqrt(c). Every step
    // takes a relative error e to below 1.6 e^2.
    let three = times(&ONE, 3);
    let guess: Fixed = [0, 0, 0, 0, 0, 0, 889058230, 2];
    let slope: Fixed = [0, 0, 0, 0, 0, 0, 1431655765, 1];
    let mut r = sub(&guess, &mul(&slope, c));
    let mut i = 0;
    while i < ROOT_STEPS {
        r = half(&mul(&r, &sub(&three, &mul(c, &mul(&r, &r)))));
        i += 1;
    }
    mul(c, &r)
}

/// Constants that all samples share.
struct Table {
    /// 1, 1/3, 1/5 and so on.
    odd: [Fixed; TERMS],
    ln2: Fixed,
}

impl Table {
    fn new() -> Table {
        let mut odd = [[0u64; 8]; TERMS];
        let mut i = 0;
        while i < TERMS {
            odd[i] = divide(&ONE, 2 * i as u64 + 1);
            i += 1;
        }
        let mut t = Table { odd: odd, ln2: [0; 8] };
        t.ln2 = t.minus_ln(&half(&ONE));
        t
    }

    /// -ln(m) for m from 1/2 to 1.
    fn minus_ln(&self, m: &Fixed) -> Fixed {
        // 2 (z + z^3 / 3 + z^5 / 5 + ...) for z = (1 - m) / (1 + m), which is
        // at most 1/3.
        let z = mul(&sub(&ONE, m), &inverse(&add(&ONE, m)));
        let square = mul(&z, &z);
        let mut r = [0u64; 8];
        let mut i = TERMS;
        while i > 0 {
            i -= 1;
            r = add(&mul(&r, &square), &self.odd[i]);
        }
        times(&mul(&r, &z), 2)
    }
}

/// x * x, in a high and a low half, for x <= 2^63.
fn square(x: u64) -> (u64, u64) {
    let x0 = x & LOW;
    let x1 = x >> 32;
    let low = x0 * x0;
    let cross = x1 * x0;
    let mid = 2 * (cross & LOW) + (low >> 32);
    (x1 * x1 + 2 * (cross >> 32) + (mid >> 32), (mid << 32) | (low & LOW))
}

/// All ones if x is negative as a signed number, else 0.
fn sign_mask(x: u64) -> u64 {
    (x >> 63).wrapping_neg()
}

/// `N` samples for sigma^2 = 2^lg, with lg even and at most 80, from
/// SHAKE256(seed). A sample v is given as v mod q.
pub fn sample(lg: u32, seed: &[u8], q: u64) -> [u64; N] {
    let table = Table::new();
    // 1 - 1 / (12 sigma^2)
    let mut twelfth = divide(&ONE, 12);
    let mut i = 0;
    while i < lg {
        twelfth = half(&twelfth);
        i += 1;
    }
    let factor = sub(&ONE, &twelfth);

    let mut xof = Sponge::shake256();
    xof.absorb(seed);
    let mut out = [0u64; N];
    let mut count = 0;
    while count < N {
        // x0 and x1, times 2^63.
        let mut x = [0u64; 2];
        let mut negative = [0u64; 2];
        let mut j = 0;
        while j < 2 {
            let mut b = [0u8; 8];
            xof.squeeze(&mut b);
            let mut k = 0;
            while k < 8 {
                x[j] |= (b[k] as u64) << (8 * k) as u32;
                k += 1;
            }
            negative[j] = sign_mask(x[j]);
            x[j] = (x[j] ^ negative[j]).wrapping_sub(negative[j]);
            j += 1;
        }
        // s * 2^126
        let (high0, low0) = square(x[0]);
        let (high1, low1) = square(x[1]);
        let low = low0.wrapping_add(low1);
        let high = high0 + high1 + (low < low0) as u64;
        if high >> 62 != 0 || (high | low) == 0 {
            continue;
        }
        let s: Fixed = [low & LOW, low >> 32, high & LOW, high >> 32, 0, 0, 0, 0];

        // s = m / 2^k with m from 1/2 to 1, and -ln(s) = k ln(2) - ln(m).
        let (top, up) = normalize(&s, 1);
        let k = up - 130;
        let m = down_a_word(&top);
        let ln = add(&table.minus_ln(&m), &times(&table.ln2, k));
        // A sample is x sqrt(2^(lg + 1) factor ln 2^k / m). An even power of
        // 2 can leave the root, so let c be 2^(1 + k % 2) factor ln / m, and
        // c = r / 4^t * 2^32 with r from 1/4 to 1.
        let inverse_2m = inverse(&add(&m, &m));
        let c = times(&mul(&mul(&factor, &ln), &inverse_2m), 4);
        let c = select(&c, &add(&c, &c), (k & 1).wrapping_neg());
        let (top, up) = normalize(&c, 2);
        let r = root(&down_a_word(&top));
        // c is below 2^10, so the sample is x 2^(k / 2) / 2^63 times the root
        // of r over 2^(shift - 63), with a shift of at least 18.
        let shift = 47 - (lg / 2) as u64 + up / 2;
        let far = (63u64.wrapping_sub(shift) >> 63).wrapping_neg();
        j = 0;
        while j < 2 {
            let big = x[j] << (k / 2) as u32;
            let wide = mul(&[0, 0, 0, 0, 0, 0, big & LOW, big >> 32], &r);
            let whole = (wide[7] << 32) | wide[6];
            let nearest = (whole + (1 << ((shift - 1) & 63) as u32)) >> (shift & 63) as u32;
            let v = nearest & !far;
            // q - v for negative ones, but 0 for 0.
            let flip = negative[j] & sign_mask(v.wrapping_neg());
            out[count + j] = v ^ ((v ^ (q - v)) & flip);
            j += 1;
        }
        count += 2;
    }
    out
}

/// Without the lowest word, and the others one place down.
fn down_a_word(a: &Fixed) -> Fixed {
    let mut r = [0u64; 8];
    let mut i = 0;
    while i < 7 {
        r[i] = a[i + 1];
        i += 1;
    }
    r
}
