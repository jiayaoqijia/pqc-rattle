// Sorting in steps that do not depend on the values, for sampling polynomials
// of fixed weight.
//
// This is Batcher's merge exchange (Knuth, volume 3, algorithm 5.2.2M): the
// positions that it compares depend only on the length, and each exchange
// is done with masks.

/// Puts the smaller value at i and the larger one at j.
fn exchange(x: &mut [u32], i: usize, j: usize) {
    let a = x[i];
    let b = x[j];
    // All ones when b < a.
    let less = (((b as u64).wrapping_sub(a as u64)) >> 32) as u32;
    let d = (a ^ b) & less;
    x[i] = a ^ d;
    x[j] = b ^ d;
}

/// Sorts in ascending order. The steps depend only on the length.
pub fn sort_u32(x: &mut [u32]) {
    let n = x.len();
    if n < 2 {
        return;
    }
    let mut top = 1;
    while top < n - top {
        top += top;
    }
    let mut p = top;
    while p > 0 {
        let mut i = 0;
        while i < n - p {
            if i & p == 0 {
                exchange(x, i, i + p);
            }
            i += 1;
        }
        let mut q = top;
        while q > p {
            i = 0;
            while i < n - q {
                if i & p == 0 {
                    exchange(x, i + p, i + q);
                }
                i += 1;
            }
            q /= 2;
        }
        p /= 2;
    }
}
