// LMS and HSS hash-based signatures (RFC 8554) with the parameter sets of
// NIST SP 800-208: SHA-256, SHA-256/192, SHAKE256/256 and SHAKE256/192.
//
// Verification follows RFC 8554 Algorithms 4b, 6a and section 6.3. Key
// generation and signing use the pseudorandom key generation of RFC 8554
// Appendix A, so a private key is just a seed and the identifier I.
//
// THE SIGNER IS STATEFUL. Every leaf index q (and every HSS state) may be
// used for at most one message. Signing two different messages with the
// same q lets an attacker forge signatures. The functions here keep no
// state: the caller passes q in, gets the next q back, and must store it
// durably before releasing the signature. Never sign with a restored or
// copied state.
//
// Trees are recomputed from the seed on every call, which needs almost no
// memory but costs about 2^h one-time key generations per signature. This
// is fine for h = 5 and 10 and very slow for h = 20 and 25.
//
// Plain loops and fixed-size arrays only, so the file builds with both
// rustc and the Rattle Rust dialect.

use sha2::Sha256;
use sha3::Sponge;

// LM-OTS type codes (RFC 8554 section 4.1, RFC 9858 section 3).
pub const LMOTS_SHA256_N32_W1: u32 = 1;
pub const LMOTS_SHA256_N32_W2: u32 = 2;
pub const LMOTS_SHA256_N32_W4: u32 = 3;
pub const LMOTS_SHA256_N32_W8: u32 = 4;
pub const LMOTS_SHA256_N24_W1: u32 = 5;
pub const LMOTS_SHA256_N24_W2: u32 = 6;
pub const LMOTS_SHA256_N24_W4: u32 = 7;
pub const LMOTS_SHA256_N24_W8: u32 = 8;
pub const LMOTS_SHAKE_N32_W1: u32 = 9;
pub const LMOTS_SHAKE_N32_W2: u32 = 10;
pub const LMOTS_SHAKE_N32_W4: u32 = 11;
pub const LMOTS_SHAKE_N32_W8: u32 = 12;
pub const LMOTS_SHAKE_N24_W1: u32 = 13;
pub const LMOTS_SHAKE_N24_W2: u32 = 14;
pub const LMOTS_SHAKE_N24_W4: u32 = 15;
pub const LMOTS_SHAKE_N24_W8: u32 = 16;

// LMS type codes (RFC 8554 section 5.1, RFC 9858 section 4).
pub const LMS_SHA256_M32_H5: u32 = 5;
pub const LMS_SHA256_M32_H10: u32 = 6;
pub const LMS_SHA256_M32_H15: u32 = 7;
pub const LMS_SHA256_M32_H20: u32 = 8;
pub const LMS_SHA256_M32_H25: u32 = 9;
pub const LMS_SHA256_M24_H5: u32 = 10;
pub const LMS_SHA256_M24_H10: u32 = 11;
pub const LMS_SHA256_M24_H15: u32 = 12;
pub const LMS_SHA256_M24_H20: u32 = 13;
pub const LMS_SHA256_M24_H25: u32 = 14;
pub const LMS_SHAKE_M32_H5: u32 = 15;
pub const LMS_SHAKE_M32_H10: u32 = 16;
pub const LMS_SHAKE_M32_H15: u32 = 17;
pub const LMS_SHAKE_M32_H20: u32 = 18;
pub const LMS_SHAKE_M32_H25: u32 = 19;
pub const LMS_SHAKE_M24_H5: u32 = 20;
pub const LMS_SHAKE_M24_H10: u32 = 21;
pub const LMS_SHAKE_M24_H15: u32 = 22;
pub const LMS_SHAKE_M24_H20: u32 = 23;
pub const LMS_SHAKE_M24_H25: u32 = 24;

/// Largest number of HSS levels (RFC 8554 section 6).
pub const MAX_LEVELS: usize = 8;

/// Length of the identifier I.
pub const ID_LEN: usize = 16;

// Domain separation values (RFC 8554 sections 4.3, 4.5, 5.3 and
// Appendix A).
const D_PBLC: u16 = 0x8080;
const D_MESG: u16 = 0x8181;
const D_LEAF: u16 = 0x8282;
const D_INTR: u16 = 0x8383;

// Appendix A index values that no chain uses (p is at most 265). The
// randomizer C is derived the way the reference implementation and the
// RFC 9858 test cases do. The two child values are a choice of this file.
const I_RANDOMIZER: u16 = 0xfffd;
const I_CHILD_SEED: u16 = 0xfffe;
const I_CHILD_ID: u16 = 0xffff;

// A hash output. Only the first n bytes are used when n = 24.
type Digest = [u8; 32];

/// An LM-OTS parameter set (RFC 8554 section 4.1).
#[derive(Clone, Copy)]
pub struct Ots {
    pub code: u32,
    pub shake: bool,
    pub n: usize,
    pub w: usize,
    pub p: usize,
    pub ls: usize,
}

/// An LMS parameter set (RFC 8554 section 5.1).
#[derive(Clone, Copy)]
pub struct Lms {
    pub code: u32,
    pub shake: bool,
    pub m: usize,
    pub h: usize,
}

// p and ls for w = 1, 2, 4, 8 (RFC 8554 Appendix B).
const P32: [usize; 4] = [265, 133, 67, 34];
const LS32: [usize; 4] = [7, 6, 4, 0];
const P24: [usize; 4] = [200, 101, 51, 26];
const LS24: [usize; 4] = [8, 6, 4, 0];

/// The LM-OTS parameters for a type code, if it is a known one.
pub fn ots_params(code: u32) -> Option<Ots> {
    if code < 1 || code > 16 {
        return None;
    }
    let k = (code - 1) as usize;
    let family = k / 4;
    let wi = k % 4;
    let n = if family % 2 == 0 { 32 } else { 24 };
    let p = if n == 32 { P32[wi] } else { P24[wi] };
    let ls = if n == 32 { LS32[wi] } else { LS24[wi] };
    Some(Ots { code: code, shake: family >= 2, n: n, w: 1usize << wi, p: p, ls: ls })
}

/// The LMS parameters for a type code, if it is a known one.
pub fn lms_params(code: u32) -> Option<Lms> {
    if code < 5 || code > 24 {
        return None;
    }
    let k = (code - 5) as usize;
    let family = k / 5;
    let m = if family % 2 == 0 { 32 } else { 24 };
    Some(Lms { code: code, shake: family >= 2, m: m, h: 5 * (k % 5 + 1) })
}

impl Ots {
    /// Length of an LM-OTS signature.
    pub fn sig_len(&self) -> usize {
        4 + self.n * (self.p + 1)
    }
}

impl Lms {
    /// Length of an LMS public key.
    pub fn pub_len(&self) -> usize {
        8 + ID_LEN + self.m
    }

    /// Length of an LMS signature made with the LM-OTS set `o`.
    pub fn sig_len(&self, o: &Ots) -> usize {
        8 + o.sig_len() + self.m * self.h
    }

    /// Number of leaves, which is the number of signatures a key can make.
    pub fn leaves(&self) -> u32 {
        1u32 << (self.h as u32)
    }
}

// The tree and the one-time keys must use the same hash.
fn matched(l: &Lms, o: &Ots) -> bool {
    l.shake == o.shake && l.m == o.n
}

// SHA-256 or SHAKE256, with the output cut to the length asked for.
#[derive(Clone, Copy)]
struct Hasher {
    shake: bool,
    sha: Sha256,
    xof: Sponge,
}

impl Hasher {
    fn new(shake: bool) -> Hasher {
        Hasher { shake: shake, sha: Sha256::new(), xof: Sponge::shake256() }
    }

    fn update(&mut self, data: &[u8]) {
        if self.shake {
            self.xof.absorb(data);
        } else {
            self.sha.update(data);
        }
    }

    // Writes the first out.len() bytes of the hash; out.len() <= 32.
    fn finish(&mut self, out: &mut [u8]) {
        if self.shake {
            self.xof.squeeze(out);
        } else {
            let d = self.sha.finalize();
            let mut i = 0;
            while i < out.len() {
                out[i] = d[i];
                i += 1;
            }
        }
    }
}

fn be32(b: &[u8], at: usize) -> u32 {
    ((b[at] as u32) << 24) | ((b[at + 1] as u32) << 16) | ((b[at + 2] as u32) << 8) | (b[at + 3] as u32)
}

fn u32str(x: u32) -> [u8; 4] {
    [(x >> 24) as u8, (x >> 16) as u8, (x >> 8) as u8, x as u8]
}

fn u16str(x: u16) -> [u8; 2] {
    [(x >> 8) as u8, x as u8]
}

fn append(out: &mut Vec<u8>, src: &[u8]) {
    let mut i = 0;
    while i < src.len() {
        out.push(src[i]);
        i += 1;
    }
}

fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

// A hasher that has absorbed I || u32str(q) || u16str(d).
fn start(shake: bool, id: &[u8], q: u32, d: u16) -> Hasher {
    let mut h = Hasher::new(shake);
    h.update(id);
    h.update(&u32str(q));
    h.update(&u16str(d));
    h
}

/// The i-th w-bit coefficient of s (RFC 8554 section 3.1.3).
fn coef(s: &[u8], i: usize, w: usize) -> usize {
    let per_byte = 8 / w;
    let shift = 8 - w * (i % per_byte) - w;
    ((s[i * w / 8] as usize) >> shift) & ((1usize << w) - 1)
}

/// Hashes the message and appends the checksum: Q || Cksm(Q)
/// (RFC 8554 section 4.4 and step 3 of Algorithms 3 and 4b).
fn message_digits(o: &Ots, id: &[u8], q: u32, c: &[u8], msg: &[u8]) -> [u8; 34] {
    let mut out = [0u8; 34];
    let mut h = start(o.shake, id, q, D_MESG);
    h.update(c);
    h.update(msg);
    h.finish(&mut out[0..o.n]);
    let top = (1usize << o.w) - 1;
    let count = o.n * 8 / o.w;
    let mut sum = 0usize;
    let mut i = 0;
    while i < count {
        sum += top - coef(&out, i, o.w);
        i += 1;
    }
    let cksm = (sum << o.ls) & 0xffff;
    out[o.n] = (cksm >> 8) as u8;
    out[o.n + 1] = cksm as u8;
    out
}

/// Advances x along chain i from step `from` to step `to`
/// (the inner loop of RFC 8554 Algorithms 1, 3 and 4b).
fn chain(o: &Ots, id: &[u8], q: u32, i: usize, from: usize, to: usize, x: &mut Digest) {
    let base = start(o.shake, id, q, i as u16);
    let mut j = from;
    while j < to {
        let mut h = base;
        h.update(&[j as u8]);
        h.update(&x[0..o.n]);
        h.finish(&mut x[0..o.n]);
        j += 1;
    }
}

/// LM-OTS public key candidate Kc from a signature (RFC 8554 Algorithm 4b).
/// `sig` must be exactly one LM-OTS signature of type `o`.
fn ots_candidate(o: &Ots, id: &[u8], q: u32, msg: &[u8], sig: &[u8]) -> Option<Digest> {
    if sig.len() != o.sig_len() {
        return None;
    }
    if be32(sig, 0) != o.code {
        return None;
    }
    let n = o.n;
    let digits = message_digits(o, id, q, &sig[4..4 + n], msg);
    let top = (1usize << o.w) - 1;
    let mut kc = start(o.shake, id, q, D_PBLC);
    let mut i = 0;
    while i < o.p {
        let at = 4 + n * (i + 1);
        let mut tmp = [0u8; 32];
        let mut k = 0;
        while k < n {
            tmp[k] = sig[at + k];
            k += 1;
        }
        chain(o, id, q, i, coef(&digits, i, o.w), top, &mut tmp);
        kc.update(&tmp[0..n]);
        i += 1;
    }
    let mut out = [0u8; 32];
    kc.finish(&mut out[0..n]);
    Some(out)
}

/// LMS root candidate Tc from a signature (RFC 8554 Algorithm 6a).
/// `sig` must be exactly one LMS signature.
fn lms_candidate(l: &Lms, o: &Ots, id: &[u8], msg: &[u8], sig: &[u8]) -> Option<Digest> {
    if sig.len() < 8 {
        return None;
    }
    let q = be32(sig, 0);
    if be32(sig, 4) != o.code {
        return None;
    }
    let ots_end = 4 + o.sig_len();
    if sig.len() < ots_end + 4 {
        return None;
    }
    if be32(sig, ots_end) != l.code {
        return None;
    }
    if q >= l.leaves() || sig.len() != l.sig_len(o) {
        return None;
    }
    let kc = match ots_candidate(o, id, q, msg, &sig[4..ots_end]) {
        Some(k) => k,
        None => return None,
    };
    let m = l.m;
    let mut node = l.leaves() + q;
    let mut tmp = [0u8; 32];
    let mut h = start(l.shake, id, node, D_LEAF);
    h.update(&kc[0..m]);
    h.finish(&mut tmp[0..m]);
    let mut i = 0;
    while i < l.h {
        let at = ots_end + 4 + i * m;
        let mut h = start(l.shake, id, node / 2, D_INTR);
        if node % 2 == 1 {
            h.update(&sig[at..at + m]);
            h.update(&tmp[0..m]);
        } else {
            h.update(&tmp[0..m]);
            h.update(&sig[at..at + m]);
        }
        h.finish(&mut tmp[0..m]);
        node /= 2;
        i += 1;
    }
    Some(tmp)
}

/// Length of the LMS public key at the start of `b`, if it is well formed
/// and all there.
fn lms_pub_len(b: &[u8]) -> Option<usize> {
    if b.len() < 8 {
        return None;
    }
    let l = match lms_params(be32(b, 0)) {
        Some(l) => l,
        None => return None,
    };
    let o = match ots_params(be32(b, 4)) {
        Some(o) => o,
        None => return None,
    };
    if !matched(&l, &o) || b.len() < l.pub_len() {
        return None;
    }
    Some(l.pub_len())
}

/// Length of the LMS signature at the start of `b`, if its type codes are
/// known and it is all there.
fn lms_sig_len(b: &[u8]) -> Option<usize> {
    if b.len() < 8 {
        return None;
    }
    let o = match ots_params(be32(b, 4)) {
        Some(o) => o,
        None => return None,
    };
    let at = 4 + o.sig_len();
    if b.len() < at + 4 {
        return None;
    }
    let l = match lms_params(be32(b, at)) {
        Some(l) => l,
        None => return None,
    };
    let total = l.sig_len(&o);
    if b.len() < total {
        return None;
    }
    Some(total)
}

/// LMS signature verification (RFC 8554 Algorithm 6).
/// `pk` is u32str(type) || u32str(otstype) || I || T[1].
pub fn lms_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() < 8 {
        return false;
    }
    let l = match lms_params(be32(pk, 0)) {
        Some(l) => l,
        None => return false,
    };
    let o = match ots_params(be32(pk, 4)) {
        Some(o) => o,
        None => return false,
    };
    if !matched(&l, &o) || pk.len() != l.pub_len() {
        return false;
    }
    let id = &pk[8..8 + ID_LEN];
    match lms_candidate(&l, &o, id, msg, sig) {
        Some(tc) => same(&tc[0..l.m], &pk[8 + ID_LEN..pk.len()]),
        None => false,
    }
}

/// HSS signature verification (RFC 8554 section 6.3).
/// `pk` is u32str(L) || the top-level LMS public key.
pub fn hss_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() < 4 || sig.len() < 4 {
        return false;
    }
    let levels = be32(pk, 0);
    if levels < 1 || levels > MAX_LEVELS as u32 {
        return false;
    }
    let nspk = be32(sig, 0);
    if nspk != levels - 1 {
        return false;
    }
    // The key that checks the next signature: first the one in pk, then
    // each signed public key in turn.
    let mut key = [0u8; 56];
    let mut key_len = pk.len() - 4;
    if key_len > 56 {
        return false;
    }
    let mut k = 0;
    while k < key_len {
        key[k] = pk[4 + k];
        k += 1;
    }
    let mut pos = 4;
    let mut i = 0;
    while i < nspk {
        let sig_len = match lms_sig_len(&sig[pos..sig.len()]) {
            Some(n) => n,
            None => return false,
        };
        let pub_at = pos + sig_len;
        let pub_len = match lms_pub_len(&sig[pub_at..sig.len()]) {
            Some(n) => n,
            None => return false,
        };
        if !lms_verify(&key[0..key_len], &sig[pub_at..pub_at + pub_len], &sig[pos..pub_at]) {
            return false;
        }
        key_len = pub_len;
        k = 0;
        while k < key_len {
            key[k] = sig[pub_at + k];
            k += 1;
        }
        pos = pub_at + pub_len;
        i += 1;
    }
    lms_verify(&key[0..key_len], msg, &sig[pos..sig.len()])
}

/// Appendix A: H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED),
/// cut to n bytes. This is x_q[i] when i < p.
fn prf(shake: bool, n: usize, id: &[u8], q: u32, i: u16, seed: &[u8]) -> Digest {
    let mut out = [0u8; 32];
    let mut h = start(shake, id, q, i);
    h.update(&[0xff]);
    h.update(seed);
    h.finish(&mut out[0..n]);
    out
}

/// LM-OTS public key K for leaf q (RFC 8554 Algorithm 1, with the private
/// key of Appendix A).
fn ots_public(o: &Ots, id: &[u8], seed: &[u8], q: u32) -> Digest {
    let top = (1usize << o.w) - 1;
    let mut k = start(o.shake, id, q, D_PBLC);
    let mut i = 0;
    while i < o.p {
        let mut x = prf(o.shake, o.n, id, q, i as u16, seed);
        chain(o, id, q, i, 0, top, &mut x);
        k.update(&x[0..o.n]);
        i += 1;
    }
    let mut out = [0u8; 32];
    k.finish(&mut out[0..o.n]);
    out
}

/// Appends the LM-OTS signature of a message (RFC 8554 Algorithm 3).
fn ots_sign(o: &Ots, id: &[u8], seed: &[u8], q: u32, c: &[u8], msg: &[u8], out: &mut Vec<u8>) {
    append(out, &u32str(o.code));
    append(out, c);
    let digits = message_digits(o, id, q, c, msg);
    let mut i = 0;
    while i < o.p {
        let mut x = prf(o.shake, o.n, id, q, i as u16, seed);
        chain(o, id, q, i, 0, coef(&digits, i, o.w), &mut x);
        append(out, &x[0..o.n]);
        i += 1;
    }
}

/// T[r], the hash of tree node r for 1 <= r < 2^(h+1), computed from the
/// leaves below it with a stack (RFC 8554 section 5.3 and Appendix C).
fn tree_node(l: &Lms, o: &Ots, id: &[u8], seed: &[u8], r: u32) -> Digest {
    let m = l.m;
    // k is the height of r above the leaves.
    let mut k = l.h as u32;
    let mut t = r;
    while t > 1 {
        t >>= 1;
        k -= 1;
    }
    let first = r << k;
    let count = 1u32 << k;
    let mut stack = [[0u8; 32]; 26];
    let mut sp = 0;
    let mut i = 0u32;
    while i < count {
        let mut node = first + i;
        let key = ots_public(o, id, seed, node - l.leaves());
        let mut tmp = [0u8; 32];
        let mut h = start(l.shake, id, node, D_LEAF);
        h.update(&key[0..m]);
        h.finish(&mut tmp[0..m]);
        let mut j = i;
        while j % 2 == 1 {
            node /= 2;
            j /= 2;
            sp -= 1;
            let mut h = start(l.shake, id, node, D_INTR);
            h.update(&stack[sp][0..m]);
            h.update(&tmp[0..m]);
            h.finish(&mut tmp[0..m]);
        }
        stack[sp] = tmp;
        sp += 1;
        i += 1;
    }
    stack[0]
}

fn key_ok(l: &Lms, o: &Ots, id: &[u8], seed: &[u8]) -> bool {
    matched(l, o) && id.len() == ID_LEN && seed.len() == l.m
}

/// LMS public key from a seed (RFC 8554 section 5.3 and Appendix A).
/// `seed` is m bytes and `id` is the 16-byte I. Returns
/// u32str(type) || u32str(otstype) || I || T[1], or None if the
/// parameters do not fit together.
pub fn lms_keygen(l: &Lms, o: &Ots, id: &[u8], seed: &[u8]) -> Option<Vec<u8>> {
    if !key_ok(l, o, id, seed) {
        return None;
    }
    let root = tree_node(l, o, id, seed, 1);
    let mut out = Vec::new();
    append(&mut out, &u32str(l.code));
    append(&mut out, &u32str(o.code));
    append(&mut out, id);
    append(&mut out, &root[0..l.m]);
    Some(out)
}

/// LMS signature with leaf q and a caller-chosen n-byte randomizer C
/// (RFC 8554 section 5.4.1 and Appendix D). Returns the signature and the
/// next q. The caller must never use this q again.
pub fn lms_sign_with_c(l: &Lms, o: &Ots, id: &[u8], seed: &[u8], q: u32, c: &[u8], msg: &[u8]) -> Option<(Vec<u8>, u32)> {
    if !key_ok(l, o, id, seed) || c.len() != o.n || q >= l.leaves() {
        return None;
    }
    let mut out = Vec::new();
    append(&mut out, &u32str(q));
    ots_sign(o, id, seed, q, c, msg, &mut out);
    append(&mut out, &u32str(l.code));
    // path[i] is the sibling of the i-th node on the way to the root.
    let mut node = l.leaves() + q;
    let mut i = 0;
    while i < l.h {
        let sibling = tree_node(l, o, id, seed, node ^ 1);
        append(&mut out, &sibling[0..l.m]);
        node /= 2;
        i += 1;
    }
    Some((out, q + 1))
}

/// LMS signature with leaf q (RFC 8554 section 5.4.1). The randomizer C is
/// derived from the seed and q. Returns the signature and the next q, or
/// None when q is past the last leaf. The caller must never use this q
/// again.
pub fn lms_sign(l: &Lms, o: &Ots, id: &[u8], seed: &[u8], q: u32, msg: &[u8]) -> Option<(Vec<u8>, u32)> {
    if !key_ok(l, o, id, seed) {
        return None;
    }
    let c = prf(o.shake, o.n, id, q, I_RANDOMIZER, seed);
    lms_sign_with_c(l, o, id, seed, q, &c[0..o.n], msg)
}

fn levels_ok(lms: &[Lms], ots: &[Ots]) -> bool {
    lms.len() >= 1 && lms.len() <= MAX_LEVELS && ots.len() == lms.len()
}

/// HSS signature from the seed, I and leaf index of every level
/// (RFC 8554 Algorithm 8, without stored state). Level i signs the public
/// key of level i + 1 with its leaf q[i], and the last level signs the
/// message. Each seeds[i] holds m bytes for level i.
pub fn hss_sign_keys(lms: &[Lms], ots: &[Ots], seeds: &[[u8; 32]], ids: &[[u8; 16]], q: &[u32], msg: &[u8]) -> Option<Vec<u8>> {
    if !levels_ok(lms, ots) {
        return None;
    }
    let levels = lms.len();
    if seeds.len() != levels || ids.len() != levels || q.len() != levels {
        return None;
    }
    let mut out = Vec::new();
    append(&mut out, &u32str((levels - 1) as u32));
    let mut i = 0;
    while i < levels {
        let last = i + 1 == levels;
        let child = if last {
            Vec::new()
        } else {
            let n = lms[i + 1].m;
            match lms_keygen(&lms[i + 1], &ots[i + 1], &ids[i + 1], &seeds[i + 1][0..n]) {
                Some(k) => k,
                None => return None,
            }
        };
        let n = lms[i].m;
        let signed = if last {
            lms_sign(&lms[i], &ots[i], &ids[i], &seeds[i][0..n], q[i], msg)
        } else {
            lms_sign(&lms[i], &ots[i], &ids[i], &seeds[i][0..n], q[i], &child)
        };
        match signed {
            Some((s, _next)) => append(&mut out, &s),
            None => return None,
        }
        append(&mut out, &child);
        i += 1;
    }
    Some(out)
}

/// HSS public key from the top-level seed and I (RFC 8554 Algorithm 7):
/// u32str(L) || the top-level LMS public key. L is lms.len().
pub fn hss_keygen(lms: &[Lms], ots: &[Ots], id: &[u8], seed: &[u8]) -> Option<Vec<u8>> {
    if !levels_ok(lms, ots) {
        return None;
    }
    let top = match lms_keygen(&lms[0], &ots[0], id, seed) {
        Some(k) => k,
        None => return None,
    };
    let mut out = Vec::new();
    append(&mut out, &u32str(lms.len() as u32));
    append(&mut out, &top);
    Some(out)
}

/// The first state of an HSS signer: leaf 0 at every level.
pub fn hss_first_state() -> [u32; MAX_LEVELS] {
    [0u32; MAX_LEVELS]
}

/// HSS signature (RFC 8554 Algorithm 8) from the top-level seed and I.
///
/// `state[i]` is the leaf in use at level i. The seed and I of the tree
/// under leaf q of a level are derived from that level's seed, I and q,
/// so nothing but `state` has to be stored. Returns the signature and
/// the state for the next signature; store that before releasing the
/// signature and never sign with an old state again. Once the key is
/// used up the returned state has state[0] equal to the number of top
/// leaves, and signing with it returns None.
pub fn hss_sign(lms: &[Lms], ots: &[Ots], id: &[u8], seed: &[u8], state: &[u32; MAX_LEVELS], msg: &[u8]) -> Option<(Vec<u8>, [u32; MAX_LEVELS])> {
    if !levels_ok(lms, ots) {
        return None;
    }
    let levels = lms.len();
    let mut i = 0;
    while i < levels {
        if !matched(&lms[i], &ots[i]) || state[i] >= lms[i].leaves() {
            return None;
        }
        i += 1;
    }
    if id.len() != ID_LEN || seed.len() != lms[0].m {
        return None;
    }
    let mut seeds = [[0u8; 32]; MAX_LEVELS];
    let mut ids = [[0u8; 16]; MAX_LEVELS];
    let mut k = 0;
    while k < seed.len() {
        seeds[0][k] = seed[k];
        k += 1;
    }
    k = 0;
    while k < ID_LEN {
        ids[0][k] = id[k];
        k += 1;
    }
    i = 1;
    while i < levels {
        let shake = lms[i].shake;
        let n = lms[i].m;
        let up = lms[i - 1].m;
        let s = prf(shake, n, &ids[i - 1], state[i - 1], I_CHILD_SEED, &seeds[i - 1][0..up]);
        let d = prf(shake, n, &ids[i - 1], state[i - 1], I_CHILD_ID, &seeds[i - 1][0..up]);
        seeds[i] = s;
        k = 0;
        while k < ID_LEN {
            ids[i][k] = d[k];
            k += 1;
        }
        i += 1;
    }
    let sig = match hss_sign_keys(lms, ots, &seeds[0..levels], &ids[0..levels], &state[0..levels], msg) {
        Some(s) => s,
        None => return None,
    };
    // Step to the next leaf, moving up a level whenever a tree is used up.
    let mut next = *state;
    let mut carry = true;
    i = levels;
    while carry && i > 0 {
        i -= 1;
        next[i] += 1;
        carry = i > 0 && next[i] == lms[i].leaves();
        if carry {
            next[i] = 0;
        }
    }
    Some((sig, next))
}
