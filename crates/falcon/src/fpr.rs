// Floating-point numbers for Falcon, computed with integers only.
//
// A number is the u64 that holds its IEEE 754 binary64 form. Results are
// those of the processor's own arithmetic, rounded to nearest and ties to
// even, except that subnormals become zero, and infinities and NaNs are
// neither made nor understood. Integers are used because the time that a
// processor takes to divide or to find a square root can depend on secrets.
//
// Follows fpr.c and fpr.h of the Falcon reference implementation; see
// ../LICENSE-falcon.

pub type Fpr = u64;

pub const ZERO: Fpr = 0;
pub const ONE: Fpr = 0x3ff0000000000000;
pub const Q: Fpr = 4667981563525332992;
pub const INVERSE_OF_Q: Fpr = 4545632735260551042;
pub const LOG2: Fpr = 4604418534313441775;
pub const INV_LOG2: Fpr = 4609176140021203710;
const PTWO63: Fpr = 4890909195324358656;

const SIGN: u64 = 1 << 63;
const FRACTION: u64 = (1 << 52) - 1;

/// All ones if bit is 1, 0 if it is 0.
fn mask(bit: u64) -> u64 {
    bit.wrapping_neg()
}

/// 1 if x is not 0.
fn nonzero(x: u64) -> u64 {
    (x | x.wrapping_neg()) >> 63
}

/// The biased exponent, 0 for zero.
fn exponent(x: Fpr) -> i32 {
    ((x >> 52) & 0x7ff) as i32
}

/// The fraction with its leading 1, also for zero.
fn fraction(x: Fpr) -> u64 {
    (x & FRACTION) | (1 << 52)
}

/// 1 unless x is zero.
fn is_number(x: Fpr) -> u64 {
    ((exponent(x) + 0x7ff) >> 11) as u64
}

/// x * y, in a high and a low half.
fn wide(x: u64, y: u64) -> (u64, u64) {
    let x0 = x & 0xffffffff;
    let x1 = x >> 32;
    let y0 = y & 0xffffffff;
    let y1 = y >> 32;
    let low = x0 * y0;
    let mid = x1 * y0 + (low >> 32);
    let mid2 = x0 * y1 + (mid & 0xffffffff);
    let high = x1 * y1 + (mid >> 32) + (mid2 >> 32);
    (high, (mid2 << 32) | (low & 0xffffffff))
}

/// (-1)^s * m * 2^e, for m = 0 or 2^54 <= m < 2^55 whose lowest bit also
/// stands for all bits below it.
fn pack(s: u64, e: i32, m: u64) -> Fpr {
    let e = e + 1076;
    let m = m & !mask((e as u32 >> 31) as u64);
    let e = (e as i64 as u64) & mask(m >> 54);
    let x = ((s << 63) | (m >> 2)).wrapping_add(e << 52);
    // Up if the last three bits are 011, 110 or 111.
    x.wrapping_add((0xc8u64 >> (m & 7) as u32) & 1)
}

/// Shifts m to bring its top bit to place 63, and lowers e to match.
fn normalize(m: u64, e: i32) -> (u64, i32) {
    let mut m = m;
    let mut e = e - 63;
    let mut s = 32u32;
    while s > 0 {
        let keep = nonzero(m >> (64 - s));
        m ^= (m ^ (m << s)) & !mask(keep);
        e += keep as i32 * s as i32;
        s /= 2;
    }
    (m, e)
}

/// Drops nine bits, with the lowest kept one standing for them.
fn drop9(m: u64) -> u64 {
    (m | ((m & 0x1ff) + 0x1ff)) >> 9
}

/// The number nearest to i, which is not -2^63.
pub fn of(i: i64) -> Fpr {
    let s = (i as u64) >> 63;
    let size = (i as u64 ^ mask(s)).wrapping_add(s);
    let (m, e) = normalize(size, 9);
    let some = nonzero(size);
    pack(s, e & mask(some) as i32, drop9(m) & mask(some))
}

/// The nearest integer, the even one of two. x is below 2^63 in size.
pub fn rint(x: Fpr) -> i64 {
    let m = ((x << 10) | (1 << 62)) & (SIGN - 1);
    let e = 1085 - exponent(x);
    let m = m & mask(((e - 64) as u32 >> 31) as u64);
    let e = (e & 63) as u32;
    let d = m << (63 - e);
    // The last kept bit, the first dropped one, and whether more are set.
    let f = (d >> 61) | nonzero(d & ((1 << 61) - 1));
    let m = (m >> e) + ((0xc8u64 >> f as u32) & 1);
    let s = x >> 63;
    (m ^ mask(s)).wrapping_add(s) as i64
}

/// The largest integer that is not above x.
pub fn floor(x: Fpr) -> i64 {
    let s = x >> 63;
    let m = ((x << 10) | (1 << 62)) & (SIGN - 1);
    let i = (m ^ mask(s)).wrapping_add(s) as i64;
    let e = 1085 - exponent(x);
    let i = i >> (e & 63) as u32;
    let far = mask(((63 - e) as u32 >> 31) as u64) as i64;
    i ^ ((i ^ mask(s) as i64) & far)
}

/// x without its fractional part.
pub fn trunc(x: Fpr) -> i64 {
    let m = ((x << 10) | (1 << 62)) & (SIGN - 1);
    let e = 1085 - exponent(x);
    let m = (m >> (e & 63) as u32) & mask(((e - 64) as u32 >> 31) as u64);
    let s = x >> 63;
    (m ^ mask(s)).wrapping_add(s) as i64
}

pub fn add(x: Fpr, y: Fpr) -> Fpr {
    // Let x be the larger in size, and positive if the sizes are equal.
    let diff = (x & (SIGN - 1)).wrapping_sub(y & (SIGN - 1));
    let swap = (diff >> 63) | ((1 ^ nonzero(diff)) & (x >> 63));
    let d = (x ^ y) & mask(swap);
    let x = x ^ d;
    let y = y ^ d;

    let ex = exponent(x);
    let ey = exponent(y);
    let mut m = ((x & FRACTION) | (is_number(x) << 52)) << 3;
    let mut yu = ((y & FRACTION) | (is_number(y) << 52)) << 3;
    let gap = ex - ey;
    yu &= mask(((gap - 60) as u32 >> 31) as u64);
    let gap = (gap & 63) as u32;
    let lost = (1u64 << gap) - 1;
    yu |= (yu & lost) + lost;
    yu >>= gap;
    let sx = x >> 63;
    m = m.wrapping_add(yu.wrapping_sub((yu << 1) & mask(sx ^ (y >> 63))));
    let (m, e) = normalize(m, ex - 1078);
    pack(sx, e + 9, drop9(m))
}

pub fn neg(x: Fpr) -> Fpr {
    x ^ SIGN
}

pub fn sub(x: Fpr, y: Fpr) -> Fpr {
    add(x, neg(y))
}

/// x / 2.
pub fn half(x: Fpr) -> Fpr {
    x.wrapping_sub(1 << 52) & mask(is_number(x))
}

/// x * 2^e, for a result that is in range.
pub fn scale(x: Fpr, e: i32) -> Fpr {
    x.wrapping_add(((e as i64 as u64) << 52) & mask(is_number(x)))
}

pub fn mul(x: Fpr, y: Fpr) -> Fpr {
    let (high, low) = wide(fraction(x), fraction(y));
    let mut m = (high << 14) | (low >> 50) | nonzero(low & ((1 << 50) - 1));
    let w = m >> 55;
    m ^= (m ^ ((m >> 1) | (m & 1))) & mask(w);
    let e = exponent(x) + exponent(y) - 2100 + w as i32;
    pack((x ^ y) >> 63, e, m & mask(is_number(x) & is_number(y)))
}

pub fn sqr(x: Fpr) -> Fpr {
    mul(x, x)
}

/// x / y, for y other than zero.
pub fn div(x: Fpr, y: Fpr) -> Fpr {
    let mut xu = fraction(x);
    let yu = fraction(y);
    let mut q = 0u64;
    let mut i = 0;
    while i < 55 {
        let b = (xu.wrapping_sub(yu) >> 63) ^ 1;
        xu -= mask(b) & yu;
        xu <<= 1;
        q = (q | b) << 1;
        i += 1;
    }
    q |= nonzero(xu);
    let w = q >> 55;
    q ^= (q ^ ((q >> 1) | (q & 1))) & mask(w);
    let some = is_number(x);
    let e = (exponent(x) - exponent(y) - 55 + w as i32) & mask(some) as i32;
    pack(((x ^ y) >> 63) & some, e, q & mask(some))
}

pub fn inv(x: Fpr) -> Fpr {
    div(ONE, x)
}

/// The square root of x, which is not negative.
pub fn sqrt(x: Fpr) -> Fpr {
    let e = exponent(x) - 1023;
    let mut xu = fraction(x);
    xu += xu & mask((e & 1) as u64);
    xu <<= 1;
    let e = e >> 1;
    let mut q = 0u64;
    let mut s = 0u64;
    let mut r = 1u64 << 53;
    while r > 0 {
        let t = s + r;
        let b = !mask(xu.wrapping_sub(t) >> 63);
        s += (r << 1) & b;
        xu -= t & b;
        q += r & b;
        xu <<= 1;
        r >>= 1;
    }
    q = (q << 1) | nonzero(xu);
    pack(0, e - 54, q & mask(is_number(x)))
}

/// About 2^63 * c * exp(-x), for 0 <= x < log 2 and 0 <= c < 1, from a
/// polynomial taken from the FACCT sampler.
pub fn expm_p63(x: Fpr, c: Fpr) -> u64 {
    let coefficients: [u64; 13] = [
        0x00000004741183a3,
        0x00000036548cfc06,
        0x0000024fdcbf140a,
        0x0000171d939de045,
        0x0000d00cf58f6f84,
        0x000680681cf796e3,
        0x002d82d8305b0fea,
        0x011111110e066fd0,
        0x0555555555070f00,
        0x155555555581ff00,
        0x400000000002b400,
        0x7fffffffffff4800,
        0x8000000000000000,
    ];
    let z = (trunc(mul(x, PTWO63)) as u64) << 1;
    let mut y = coefficients[0];
    let mut i = 1;
    while i < 13 {
        y = coefficients[i].wrapping_sub(wide(z, y).0);
        i += 1;
    }
    let z = (trunc(mul(c, PTWO63)) as u64) << 1;
    wide(z, y).0
}

// --------------------------------------------------------------- Fourier
//
// A real polynomial of degree n, a power of 2, is kept as its values at
// n/2 of the roots of x^n + 1: the real parts, then the imaginary ones.

/// The number that the transform uses at place i, from 2 to 1023, of its
/// tree: e^(i pi k / 1024), where k is i with its ten bits reversed.
fn root(i: usize) -> (Fpr, Fpr) {
    let mut k = 0;
    let mut b = 0;
    while b < 10 {
        k = (k << 1) | ((i >> b as u32) & 1);
        b += 1;
    }
    if k <= 512 {
        (COS[k], COS[512 - k])
    } else {
        (neg(COS[1024 - k]), COS[k - 512])
    }
}

fn complex_mul(a: (Fpr, Fpr), b: (Fpr, Fpr)) -> (Fpr, Fpr) {
    (
        sub(mul(a.0, b.0), mul(a.1, b.1)),
        add(mul(a.0, b.1), mul(a.1, b.0)),
    )
}

pub fn fft(f: &mut [Fpr]) {
    let n = f.len();
    let h = n / 2;
    let mut t = h;
    let mut m = 2;
    while m < n {
        let ht = t / 2;
        let mut i = 0;
        while i < m / 2 {
            let s = root(m + i);
            let mut j = i * t;
            while j < i * t + ht {
                let x = (f[j], f[j + h]);
                let y = complex_mul((f[j + ht], f[j + ht + h]), s);
                f[j] = add(x.0, y.0);
                f[j + h] = add(x.1, y.1);
                f[j + ht] = sub(x.0, y.0);
                f[j + ht + h] = sub(x.1, y.1);
                j += 1;
            }
            i += 1;
        }
        t = ht;
        m *= 2;
    }
}

pub fn ifft(f: &mut [Fpr]) {
    let n = f.len();
    let h = n / 2;
    let mut t = 1;
    let mut m = h;
    // 2 / n
    let mut scale = ONE;
    while m > 1 {
        let mut i = 0;
        while i < m / 2 {
            let r = root(m + i);
            let s = (r.0, neg(r.1));
            let mut j = 2 * i * t;
            while j < (2 * i + 1) * t {
                let x = (f[j], f[j + h]);
                let y = (f[j + t], f[j + t + h]);
                f[j] = add(x.0, y.0);
                f[j + h] = add(x.1, y.1);
                let z = complex_mul((sub(x.0, y.0), sub(x.1, y.1)), s);
                f[j + t] = z.0;
                f[j + t + h] = z.1;
                j += 1;
            }
            i += 1;
        }
        t *= 2;
        m /= 2;
        scale = half(scale);
    }
    mul_const(f, scale);
}

pub fn poly_add(a: &mut [Fpr], b: &[Fpr]) {
    let mut i = 0;
    while i < a.len() {
        a[i] = add(a[i], b[i]);
        i += 1;
    }
}

pub fn poly_sub(a: &mut [Fpr], b: &[Fpr]) {
    let mut i = 0;
    while i < a.len() {
        a[i] = sub(a[i], b[i]);
        i += 1;
    }
}

pub fn poly_neg(a: &mut [Fpr]) {
    let mut i = 0;
    while i < a.len() {
        a[i] = neg(a[i]);
        i += 1;
    }
}

pub fn mul_const(a: &mut [Fpr], c: Fpr) {
    let mut i = 0;
    while i < a.len() {
        a[i] = mul(a[i], c);
        i += 1;
    }
}

/// a * b, at the roots.
pub fn poly_mul(a: &mut [Fpr], b: &[Fpr]) {
    let h = a.len() / 2;
    let mut i = 0;
    while i < h {
        let r = complex_mul((a[i], a[i + h]), (b[i], b[i + h]));
        a[i] = r.0;
        a[i + h] = r.1;
        i += 1;
    }
}

/// a * adj(b), where adj takes complex conjugates.
pub fn poly_mul_adj(a: &mut [Fpr], b: &[Fpr]) {
    let h = a.len() / 2;
    let mut i = 0;
    while i < h {
        let r = complex_mul((a[i], a[i + h]), (b[i], neg(b[i + h])));
        a[i] = r.0;
        a[i + h] = r.1;
        i += 1;
    }
}

/// a * adj(a), which is real.
pub fn poly_norm(a: &mut [Fpr]) {
    let h = a.len() / 2;
    let mut i = 0;
    while i < h {
        a[i] = add(sqr(a[i]), sqr(a[i + h]));
        a[i + h] = ZERO;
        i += 1;
    }
}

/// a * b, for a real b.
pub fn poly_mul_real(a: &mut [Fpr], b: &[Fpr]) {
    let h = a.len() / 2;
    let mut i = 0;
    while i < h {
        a[i] = mul(a[i], b[i]);
        a[i + h] = mul(a[i + h], b[i]);
        i += 1;
    }
}

/// The LDL decomposition of [[g00, g01], [adj(g01), g11]]: g01 becomes
/// L's lower left entry and g11 becomes D's lower right one.
pub fn poly_ldl(g00: &[Fpr], g01: &mut [Fpr], g11: &mut [Fpr]) {
    let h = g00.len() / 2;
    let mut i = 0;
    while i < h {
        let a = (g00[i], g00[i + h]);
        let b = (g01[i], g01[i + h]);
        let m = inv(add(sqr(a.0), sqr(a.1)));
        let mu = complex_mul(b, (mul(a.0, m), mul(neg(a.1), m)));
        let c = complex_mul(mu, (b.0, neg(b.1)));
        g11[i] = sub(g11[i], c.0);
        g11[i + h] = sub(g11[i + h], c.1);
        g01[i] = mu.0;
        g01[i + h] = neg(mu.1);
        i += 1;
    }
}

/// f0 and f1 with f(x) = f0(x^2) + x f1(x^2).
pub fn poly_split(f: &[Fpr], f0: &mut [Fpr], f1: &mut [Fpr]) {
    let h = f.len() / 2;
    let q = h / 2;
    f0[0] = f[0];
    f1[0] = f[h];
    let mut i = 0;
    while i < q {
        let a = (f[2 * i], f[2 * i + h]);
        let b = (f[2 * i + 1], f[2 * i + 1 + h]);
        f0[i] = half(add(a.0, b.0));
        f0[i + q] = half(add(a.1, b.1));
        let r = root(i + h);
        let t = complex_mul((sub(a.0, b.0), sub(a.1, b.1)), (r.0, neg(r.1)));
        f1[i] = half(t.0);
        f1[i + q] = half(t.1);
        i += 1;
    }
}

/// Undoes `poly_split`.
pub fn poly_merge(f: &mut [Fpr], f0: &[Fpr], f1: &[Fpr]) {
    let h = f.len() / 2;
    let q = h / 2;
    f[0] = f0[0];
    f[h] = f1[0];
    let mut i = 0;
    while i < q {
        let a = (f0[i], f0[i + q]);
        let b = complex_mul((f1[i], f1[i + q]), root(i + h));
        f[2 * i] = add(a.0, b.0);
        f[2 * i + h] = add(a.1, b.1);
        f[2 * i + 1] = sub(a.0, b.0);
        f[2 * i + 1 + h] = sub(a.1, b.1);
        i += 1;
    }
}

/// cos(k pi / 1024), for k from 0 to 512.
const COS: [Fpr; 513] = [
    0x3ff0000000000000, 0x3feffff621621d02, 0x3fefffd8858e8a92,
    0x3fefffa72c978c4f, 0x3fefff62169b92db, 0x3fefff0943c53bd1,
    0x3feffe9cb44b51a1, 0x3feffe1c6870cb77, 0x3feffd886084cd0d,
    0x3feffce09ce2a679, 0x3feffc251df1d3f8, 0x3feffb55e425fdae,
    0x3feffa72effef75d, 0x3feff97c4208c014, 0x3feff871dadb81df,
    0x3feff753bb1b9164, 0x3feff621e3796d7e, 0x3feff4dc54b1bed3,
    0x3feff3830f8d575c, 0x3feff21614e131ed, 0x3feff095658e71ad,
    0x3fefef0102826191, 0x3fefed58ecb673c4, 0x3fefeb9d2530410f,
    0x3fefe9cdad01883a, 0x3fefe7ea85482d60, 0x3fefe5f3af2e3940,
    0x3fefe3e92be9d886, 0x3fefe1cafcbd5b09, 0x3fefdf9922f73307,
    0x3fefdd539ff1f456, 0x3fefdafa7514538c, 0x3fefd88da3d12526,
    0x3fefd60d2da75c9e, 0x3fefd37914220b84, 0x3fefd0d158d86087,
    0x3fefce15fd6da67b, 0x3fefcb4703914354, 0x3fefc8646cfeb721,
    0x3fefc56e3b7d9af6, 0x3fefc26470e19fd3, 0x3fefbf470f0a8d88,
    0x3fefbc1617e44186, 0x3fefb8d18d66adb7, 0x3fefb5797195d741,
    0x3fefb20dc681d54d, 0x3fefae8e8e46cfbb, 0x3fefaafbcb0cfddc,
    0x3fefa7557f08a517, 0x3fefa39bac7a1791, 0x3fef9fce55adb2c8,
    0x3fef9bed7cfbde29, 0x3fef97f924c9099b, 0x3fef93f14f85ac08,
    0x3fef8fd5ffae41db, 0x3fef8ba737cb4b78, 0x3fef8764fa714ba9,
    0x3fef830f4a40c60c, 0x3fef7ea629e63d6e, 0x3fef7a299c1a322a,
    0x3fef7599a3a12077, 0x3fef70f6434b7eb7, 0x3fef6c3f7df5bbb7,
    0x3fef677556883cee, 0x3fef6297cff75cb0, 0x3fef5da6ed43685d,
    0x3fef58a2b1789e84, 0x3fef538b1faf2d07, 0x3fef4e603b0b2f2d,
    0x3fef492206bcabb4, 0x3fef43d085ff92dd, 0x3fef3e6bbc1bbc65,
    0x3fef38f3ac64e589, 0x3fef33685a3aaef0, 0x3fef2dc9c9089a9d,
    0x3fef2817fc4609ce, 0x3fef2252f7763ada, 0x3fef1c7abe284708,
    0x3fef168f53f7205d, 0x3fef1090bc898f5f, 0x3fef0a7efb9230d7,
    0x3fef045a14cf738c, 0x3feefe220c0b95ec, 0x3feef7d6e51ca3c0,
    0x3feef178a3e473c2, 0x3feeeb074c50a544, 0x3feee482e25a9dbc,
    0x3feeddeb6a078651, 0x3feed740e7684963, 0x3feed0835e999009,
    0x3feec9b2d3c3bf84, 0x3feec2cf4b1af6b2, 0x3feebbd8c8df0b74,
    0x3feeb4cf515b8811, 0x3feeadb2e8e7a88e, 0x3feea68393e65800,
    0x3fee9f4156c62dda, 0x3fee97ec36016b30, 0x3fee9084361df7f2,
    0x3fee89095bad6025, 0x3fee817bab4cd10d, 0x3fee79db29a5165a,
    0x3fee7227db6a9744, 0x3fee6a61c55d53a7, 0x3fee6288ec48e112,
    0x3fee5a9d550467d3, 0x3fee529f04729ffc, 0x3fee4a8dff81ce5e,
    0x3fee426a4b2bc17e, 0x3fee3a33ec75ce85, 0x3fee31eae870ce25,
    0x3fee298f4439197a, 0x3fee212104f686e5, 0x3fee18a02fdc66d9,
    0x3fee100cca2980ac, 0x3fee0766d9280f54, 0x3fedfeae622dbe2b,
    0x3fedf5e36a9ba59c, 0x3feded05f7de47da, 0x3fede4160f6d8d81,
    0x3feddb13b6ccc23c, 0x3fedd1fef38a915a, 0x3fedc8d7cb410260,
    0x3fedbf9e4395759a, 0x3fedb6526238a09b, 0x3fedacf42ce68ab9,
    0x3feda383a9668988, 0x3fed9a00dd8b3d46, 0x3fed906bcf328d46,
    0x3fed86c48445a44f, 0x3fed7d0b02b8ecf9, 0x3fed733f508c0dff,
    0x3fed696173c9e68b, 0x3fed5f7172888a7f, 0x3fed556f52e93eb1,
    0x3fed4b5b1b187524, 0x3fed4134d14dc93a, 0x3fed36fc7bcbfbdc,
    0x3fed2cb220e0ef9f, 0x3fed2255c6e5a4e1, 0x3fed17e7743e35dc,
    0x3fed0d672f59d2b9, 0x3fed02d4feb2bd92, 0x3fecf830e8ce467b,
    0x3feced7af43cc773, 0x3fece2b32799a060, 0x3fecd7d9898b32f6,
    0x3fecccee20c2dea0, 0x3fecc1f0f3fcfc5c, 0x3fecb6e20a00da99,
    0x3fecabc169a0b900, 0x3feca08f19b9c449, 0x3fec954b213411f5,
    0x3fec89f587029c13, 0x3fec7e8e52233cf3, 0x3fec7315899eaad7,
    0x3fec678b3488739b, 0x3fec5bef59fef85a, 0x3fec5042012b6907,
    0x3fec44833141c004, 0x3fec38b2f180bdb1, 0x3fec2cd14931e3f1,
    0x3fec20de3fa971b0, 0x3fec14d9dc465e57, 0x3fec08c426725549,
    0x3febfc9d25a1b147, 0x3febf064e15377dd, 0x3febe41b611154c1,
    0x3febd7c0ac6f952a, 0x3febcb54cb0d2327, 0x3febbed7c49380ea,
    0x3febb249a0b6c40d, 0x3feba5aa673590d2, 0x3feb98fa1fd9155e,
    0x3feb8c38d27504e9, 0x3feb7f6686e792e9, 0x3feb728345196e3e,
    0x3feb658f14fdbc47, 0x3feb5889fe921405, 0x3feb4b7409de7925,
    0x3feb3e4d3ef55712, 0x3feb3115a5f37bf3, 0x3feb23cd470013b4,
    0x3feb16742a4ca2f5, 0x3feb090a58150200, 0x3feafb8fd89f57b6,
    0x3feaee04b43c1474, 0x3feae068f345ecef, 0x3fead2bc9e21d511,
    0x3feac4ffbd3efac8, 0x3feab7325916c0d4, 0x3feaa9547a2cb98e,
    0x3fea9b66290ea1a3, 0x3fea8d676e545ad2, 0x3fea7f58529fe69d,
    0x3fea7138de9d60f5, 0x3fea63091b02fae2, 0x3fea54c91090f523,
    0x3fea4678c8119ac8, 0x3fea38184a593bc6, 0x3fea29a7a0462782,
    0x3fea1b26d2c0a75e, 0x3fea0c95eabaf937, 0x3fe9fdf4f13149de,
    0x3fe9ef43ef29af94, 0x3fe9e082edb42472, 0x3fe9d1b1f5ea80d5,
    0x3fe9c2d110f075c2, 0x3fe9b3e047f38741, 0x3fe9a4dfa42b06b2,
    0x3fe995cf2ed80d22, 0x3fe986aef1457594, 0x3fe9777ef4c7d742,
    0x3fe9683f42bd7fe1, 0x3fe958efe48e6dd7, 0x3fe94990e3ac4a6c,
    0x3fe93a22499263fb, 0x3fe92aa41fc5a815, 0x3fe91b166fd49da2,
    0x3fe90b7943575efe, 0x3fe8fbcca3ef940d, 0x3fe8ec109b486c49,
    0x3fe8dc45331698cc, 0x3fe8cc6a75184655, 0x3fe8bc806b151741,
    0x3fe8ac871ede1d88, 0x3fe89c7e9a4dd4aa, 0x3fe88c66e7481ba1,
    0x3fe87c400fba2ebf, 0x3fe86c0a1d9aa195, 0x3fe85bc51ae958cc,
    0x3fe84b7111af83fa, 0x3fe83b0e0bff976e, 0x3fe82a9c13f545ff,
    0x3fe81a1b33b57acc, 0x3fe8098b756e52fa, 0x3fe7f8ece3571771,
    0x3fe7e83f87b03686, 0x3fe7d7836cc33db2, 0x3fe7c6b89ce2d333,
    0x3fe7b5df226aafaf, 0x3fe7a4f707bf97d2, 0x3fe79400574f55e5,
    0x3fe782fb1b90b35b, 0x3fe771e75f037261, 0x3fe760c52c304764,
    0x3fe74f948da8d28d, 0x3fe73e558e079942, 0x3fe72d0837efff96,
    0x3fe71bac960e41bf, 0x3fe70a42b3176d7a, 0x3fe6f8ca99c95b75,
    0x3fe6e74454eaa8af, 0x3fe6d5afef4aafcd, 0x3fe6c40d73c18275,
    0x3fe6b25ced2fe29c, 0x3fe6a09e667f3bcd, 0x3fe68ed1eaa19c71,
    0x3fe67cf78491af10, 0x3fe66b0f3f52b386, 0x3fe6591925f0783d,
    0x3fe64715437f535b, 0x3fe63503a31c1be9, 0x3fe622e44fec22ff,
    0x3fe610b7551d2cdf, 0x3fe5fe7cbde56a10, 0x3fe5ec3495837074,
    0x3fe5d9dee73e345c, 0x3fe5c77bbe65018c, 0x3fe5b50b264f7448,
    0x3fe5a28d2a5d7250, 0x3fe59001d5f723df, 0x3fe57d69348ceca0,
    0x3fe56ac35197649f, 0x3fe5581038975137, 0x3fe5454ff5159dfc,
    0x3fe5328292a35596, 0x3fe51fa81cd99aa6, 0x3fe50cc09f59a09b,
    0x3fe4f9cc25cca486, 0x3fe4e6cabbe3e5e9, 0x3fe4d3bc6d589f7f,
    0x3fe4c0a145ec0004, 0x3fe4ad79516722f1, 0x3fe49a449b9b0939,
    0x3fe48703306091ff, 0x3fe473b51b987347, 0x3fe4605a692b32a2,
    0x3fe44cf325091dd6, 0x3fe4397f5b2a4380, 0x3fe425ff178e6bb1,
    0x3fe41272663d108c, 0x3fe3fed9534556d4, 0x3fe3eb33eabe0680,
    0x3fe3d78238c58344, 0x3fe3c3c44981c518, 0x3fe3affa292050b9,
    0x3fe39c23e3d63029, 0x3fe3884185dfeb22, 0x3fe374531b817f8d,
    0x3fe36058b10659f3, 0x3fe34c5252c14de1, 0x3fe338400d0c8e57,
    0x3fe32421ec49a61f, 0x3fe30ff7fce17035, 0x3fe2fbc24b441015,
    0x3fe2e780e3e8ea17, 0x3fe2d333d34e9bb8, 0x3fe2bedb25faf3ea,
    0x3fe2aa76e87aeb58, 0x3fe2960727629ca8, 0x3fe2818bef4d3cba,
    0x3fe26d054cdd12df, 0x3fe258734cbb7110, 0x3fe243d5fb98ac1f,
    0x3fe22f2d662c13e2, 0x3fe21a799933eb59, 0x3fe205baa17560d6,
    0x3fe1f0f08bbc861b, 0x3fe1dc1b64dc4872, 0x3fe1c73b39ae68c8,
    0x3fe1b250171373bf, 0x3fe19d5a09f2b9b8, 0x3fe188591f3a46e5,
    0x3fe1734d63dedb49, 0x3fe15e36e4dbe2bc, 0x3fe14915af336ceb,
    0x3fe133e9cfee254f, 0x3fe11eb3541b4b23, 0x3fe1097248d0a957,
    0x3fe0f426bb2a8e7e, 0x3fe0ded0b84bc4b6, 0x3fe0c9704d5d898f,
    0x3fe0b405878f85ec, 0x3fe09e907417c5e1, 0x3fe089112032b08c,
    0x3fe073879922ffee, 0x3fe05df3ec31b8b7, 0x3fe0485626ae221a,
    0x3fe032ae55edbd96, 0x3fe01cfc874c3eb7, 0x3fe00740c82b82e1,
    0x3fdfe2f64be71210, 0x3fdfb7575c24d2de, 0x3fdf8ba4dbf89aba,
    0x3fdf5fdee656cda3, 0x3fdf3405963fd067, 0x3fdf081906bff7fe,
    0x3fdedc1952ef78d6, 0x3fdeb00695f25620, 0x3fde83e0eaf85114,
    0x3fde57a86d3cd825, 0x3fde2b5d3806f63b, 0x3fddfeff66a941de,
    0x3fddd28f1481cc58, 0x3fdda60c5cfa10d9, 0x3fdd79775b86e389,
    0x3fdd4cd02ba8609d, 0x3fdd2016e8e9db5b, 0x3fdcf34baee1cd21,
    0x3fdcc66e9931c45e, 0x3fdc997fc3865389, 0x3fdc6c7f4997000b,
    0x3fdc3f6d47263129, 0x3fdc1249d8011ee7, 0x3fdbe51517ffc0d9,
    0x3fdbb7cf2304bd01, 0x3fdb8a7814fd5693, 0x3fdb5d1009e15cc0,
    0x3fdb2f971db31972, 0x3fdb020d6c7f4009, 0x3fdad473125cdc09,
    0x3fdaa6c82b6d3fca, 0x3fda790cd3dbf31b, 0x3fda4b4127dea1e5,
    0x3fda1d6543b50ac0, 0x3fd9ef7943a8ed8a, 0x3fd9c17d440df9f2,
    0x3fd993716141bdff, 0x3fd96555b7ab948f, 0x3fd9372a63bc93d7,
    0x3fd908ef81ef7bd1, 0x3fd8daa52ec8a4b0, 0x3fd8ac4b86d5ed44,
    0x3fd87de2a6aea963, 0x3fd84f6aaaf3903f, 0x3fd820e3b04eaac4,
    0x3fd7f24dd37341e4, 0x3fd7c3a9311dcce7, 0x3fd794f5e613dfae,
    0x3fd766340f2418f6, 0x3fd73763c9261092, 0x3fd7088530fa459f,
    0x3fd6d998638a0cb6, 0x3fd6aa9d7dc77e17, 0x3fd67b949cad63cb,
    0x3fd64c7ddd3f27c6, 0x3fd61d595c88c202, 0x3fd5ee27379ea693,
    0x3fd5bee78b9db3b6, 0x3fd58f9a75ab1fdd, 0x3fd5604012f467b4,
    0x3fd530d880af3c24, 0x3fd50163dc197048, 0x3fd4d1e24278e76a,
    0x3fd4a253d11b82f3, 0x3fd472b8a5571054, 0x3fd44310dc8936f0,
    0x3fd4135c94176601, 0x3fd3e39be96ec271, 0x3fd3b3cefa0414b7,
    0x3fd383f5e353b6ab, 0x3fd35410c2e18152, 0x3fd3241fb638baaf,
    0x3fd2f422daec0387, 0x3fd2c41a4e954520, 0x3fd294062ed59f06,
    0x3fd263e6995554ba, 0x3fd233bbabc3bb71, 0x3fd2038583d727be,
    0x3fd1d3443f4cdb3e, 0x3fd1a2f7fbe8f243, 0x3fd172a0d7765177,
    0x3fd1423eefc69378, 0x3fd111d262b1f677, 0x3fd0e15b4e1749ce,
    0x3fd0b0d9cfdbdb90, 0x3fd0804e05eb661e, 0x3fd04fb80e37fdae,
    0x3fd01f1806b9fdd2, 0x3fcfdcdc1adfedf9, 0x3fcf7b7480bd3802,
    0x3fcf19f97b215f1b, 0x3fceb86b462de348, 0x3fce56ca1e101a1b,
    0x3fcdf5163f01099a, 0x3fcd934fe5454311, 0x3fcd31774d2cbdee,
    0x3fcccf8cb312b286, 0x3fcc6d90535d74dd, 0x3fcc0b826a7e4f63,
    0x3fcba96334f15dad, 0x3fcb4732ef3d6722, 0x3fcae4f1d5f3b9ab,
    0x3fca82a025b00451, 0x3fca203e1b1831da, 0x3fc9bdcbf2dc4366,
    0x3fc95b49e9b62afa, 0x3fc8f8b83c69a60b, 0x3fc8961727c41804,
    0x3fc83366e89c64c6, 0x3fc7d0a7bbd2cb1c, 0x3fc76dd9de50bf31,
    0x3fc70afd8d08c4ff, 0x3fc6a81304f64ab2, 0x3fc6451a831d830d,
    0x3fc5e214448b3fc6, 0x3fc57f008654cbde, 0x3fc51bdf8597c5f2,
    0x3fc4b8b17f79fa88, 0x3fc45576b1293e5a, 0x3fc3f22f57db4893,
    0x3fc38edbb0cd8d14, 0x3fc32b7bf94516a7, 0x3fc2c8106e8e613a,
    0x3fc264994dfd3409, 0x3fc20116d4ec7bcf, 0x3fc19d8940be24e7,
    0x3fc139f0cedaf577, 0x3fc0d64dbcb26786, 0x3fc072a047ba831d,
    0x3fc00ee8ad6fb85b, 0x3fbf564e56a9730e, 0x3fbe8eb7fde4aa3f,
    0x3fbdc70ecbae9fc9, 0x3fbcff533b307dc1, 0x3fbc3785c79ec2d5,
    0x3fbb6fa6ec38f64c, 0x3fbaa7b724495c03, 0x3fb9dfb6eb24a85c,
    0x3fb917a6bc29b42c, 0x3fb84f8712c130a1, 0x3fb787586a5d5b21,
    0x3fb6bf1b3e79b129, 0x3fb5f6d00a9aa419, 0x3fb52e774a4d4d0a,
    0x3fb4661179272096, 0x3fb39d9f12c5a299, 0x3fb2d52092ce19f6,
    0x3fb20c9674ed444d, 0x3fb1440134d709b3, 0x3fb07b614e463064,
    0x3faf656e79f820e0, 0x3fadd406f9808ec9, 0x3fac428d12c0d7e3,
    0x3faab101bd5f8317, 0x3fa91f65f10dd814, 0x3fa78dbaa5874686,
    0x3fa5fc00d290cd43, 0x3fa46a396ff86179, 0x3fa2d865759455cd,
    0x3fa14685db42c17f, 0x3f9f693731d1cf01, 0x3f9c454f4ce53b1d,
    0x3f992155f7a3667e, 0x3f95fd4d21fab226, 0x3f92d936bbe30efd,
    0x3f8f6a296ab997cb, 0x3f8921d1fcdec784, 0x3f82d96b0e509703,
    0x3f7921f0fe670071, 0x3f6921f8becca4ba, 0x0000000000000000,
];
