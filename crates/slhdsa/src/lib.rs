// SLH-DSA (FIPS 205): key generation, signing and verification for the
// twelve SHA2 and SHAKE parameter sets, and for two sets with BLAKE2s that
// Starknet accounts use and that are not in FIPS 205.
//
// Ported from the algorithms in FIPS 205. The one-pass tree hash that
// builds a root and an authentication path together follows the public
// SPHINCS+ reference implementation (https://github.com/sphincs/sphincsplus,
// CC0 / public domain).
//
// The BLAKE2s sets follow src/slh-dsa and src/thirdParty/noble-post-quantum of
// starknet.js (https://github.com/starknet-io/starknet.js, commit 03a27fb, MIT).
//
// There is no random bit generator here: the caller supplies the key
// seeds, and the optional signing randomness.
//
// Plain loops and fixed-size arrays only, so the file builds with both
// rustc and the Rattle Rust dialect.

use blake2::Blake2s;
use sha2::Sha256;
use sha2::Sha512;
use sha3::Sponge;

// Largest n, WOTS+ length, FORS tree count and tree height of any set.
const MAX_N: usize = 32;
const MAX_LEN: usize = 67;
const MAX_K: usize = 35;
const MAX_HEIGHT: usize = 14;

// Winternitz parameter w = 16, so lg_w = 4 and len_2 = 3.
const W: u32 = 16;

// How the hash functions of a set are made.
const SHA2: u32 = 0;
const SHAKE: u32 = 1;
// Like SHA2, with BLAKE2s-256 for SHA-256 and the address not compressed.
const BLAKE2S: u32 = 2;
// BLAKE2s-256 with a tag for each function and a 20-byte address.
const TAGGED: u32 = 3;

#[derive(Clone, Copy)]
pub struct Params {
    pub n: usize,
    pub h: usize,
    pub d: usize,
    pub hp: usize,
    pub a: usize,
    pub k: usize,
    pub m: usize,
    hash: u32,
}

pub const SLH_DSA_SHA2_128S: Params =
    Params { n: 16, h: 63, d: 7, hp: 9, a: 12, k: 14, m: 30, hash: SHA2 };
pub const SLH_DSA_SHAKE_128S: Params =
    Params { n: 16, h: 63, d: 7, hp: 9, a: 12, k: 14, m: 30, hash: SHAKE };
pub const SLH_DSA_SHA2_128F: Params =
    Params { n: 16, h: 66, d: 22, hp: 3, a: 6, k: 33, m: 34, hash: SHA2 };
pub const SLH_DSA_SHAKE_128F: Params =
    Params { n: 16, h: 66, d: 22, hp: 3, a: 6, k: 33, m: 34, hash: SHAKE };
pub const SLH_DSA_SHA2_192S: Params =
    Params { n: 24, h: 63, d: 7, hp: 9, a: 14, k: 17, m: 39, hash: SHA2 };
pub const SLH_DSA_SHAKE_192S: Params =
    Params { n: 24, h: 63, d: 7, hp: 9, a: 14, k: 17, m: 39, hash: SHAKE };
pub const SLH_DSA_SHA2_192F: Params =
    Params { n: 24, h: 66, d: 22, hp: 3, a: 8, k: 33, m: 42, hash: SHA2 };
pub const SLH_DSA_SHAKE_192F: Params =
    Params { n: 24, h: 66, d: 22, hp: 3, a: 8, k: 33, m: 42, hash: SHAKE };
pub const SLH_DSA_SHA2_256S: Params =
    Params { n: 32, h: 64, d: 8, hp: 8, a: 14, k: 22, m: 47, hash: SHA2 };
pub const SLH_DSA_SHAKE_256S: Params =
    Params { n: 32, h: 64, d: 8, hp: 8, a: 14, k: 22, m: 47, hash: SHAKE };
pub const SLH_DSA_SHA2_256F: Params =
    Params { n: 32, h: 68, d: 17, hp: 4, a: 9, k: 35, m: 49, hash: SHA2 };
pub const SLH_DSA_SHAKE_256F: Params =
    Params { n: 32, h: 68, d: 17, hp: 4, a: 9, k: 35, m: 49, hash: SHAKE };

/// SLH-DSA-BLAKE2s-128s, the `blake2s` accounts of starknet.js. Not in FIPS
/// 205. They sign a transaction hash, as 32 big-endian bytes, under an empty
/// context.
pub const SLH_DSA_BLAKE2S_128S: Params =
    Params { n: 16, h: 63, d: 7, hp: 9, a: 12, k: 14, m: 30, hash: BLAKE2S };
/// SLH-BLAKE2s-128s, the `blake2s-tagged` accounts of starknet.js. Not in FIPS
/// 205. They sign a transaction hash, as 32 big-endian bytes, under the context
/// `STARKNET/ACCOUNT-SIGNATURE/v0`, without randomness.
pub const SLH_DSA_BLAKE2S_TAGGED_128S: Params =
    Params { n: 16, h: 63, d: 7, hp: 9, a: 12, k: 14, m: 30, hash: TAGGED };

/// A set with the SHA-256 functions of FIPS 205 for n = 16, but other trees.
/// FIPS 205 does not have such sets; Bitcoin's draft BIP 363 does.
pub const fn sha2_128(h: usize, d: usize, a: usize, k: usize, m: usize) -> Params {
    Params { n: 16, h: h, d: d, hp: h / d, a: a, k: k, m: m, hash: SHA2 }
}

impl Params {
    /// Number of n-byte strings in a WOTS+ key or signature.
    pub fn wots_len(&self) -> usize {
        2 * self.n + 3
    }

    fn fors_len(&self) -> usize {
        self.k * (self.a + 1) * self.n
    }

    fn xmss_len(&self) -> usize {
        (self.wots_len() + self.hp) * self.n
    }

    pub fn pk_len(&self) -> usize {
        2 * self.n
    }

    pub fn sk_len(&self) -> usize {
        4 * self.n
    }

    pub fn sig_len(&self) -> usize {
        self.n + self.fors_len() + self.d * self.xmss_len()
    }
}

// Pre-hash functions for HashSLH-DSA.
pub const PH_SHA2_256: u32 = 1;
pub const PH_SHA2_512: u32 = 2;
pub const PH_SHA3_256: u32 = 3;
pub const PH_SHA3_512: u32 = 4;
pub const PH_SHAKE128: u32 = 5;
pub const PH_SHAKE256: u32 = 6;

// Address types.
const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;
const WOTS_PRF: u32 = 5;
const FORS_PRF: u32 = 6;

fn copy(dst: &mut [u8], src: &[u8]) {
    let mut i = 0;
    while i < dst.len() {
        dst[i] = src[i];
        i += 1;
    }
}

// A 32-byte address is layer (4 bytes), tree (12), type (4), then three
// 4-byte words whose meaning depends on the type.

fn set_word(adrs: &mut [u8; 32], at: usize, v: u32) {
    adrs[at] = (v >> 24) as u8;
    adrs[at + 1] = (v >> 16) as u8;
    adrs[at + 2] = (v >> 8) as u8;
    adrs[at + 3] = v as u8;
}

fn set_layer(adrs: &mut [u8; 32], v: u32) {
    set_word(adrs, 0, v);
}

fn set_tree(adrs: &mut [u8; 32], v: u64) {
    set_word(adrs, 4, 0);
    set_word(adrs, 8, (v >> 32) as u32);
    set_word(adrs, 12, v as u32);
}

fn set_type_and_clear(adrs: &mut [u8; 32], t: u32) {
    set_word(adrs, 16, t);
    set_word(adrs, 20, 0);
    set_word(adrs, 24, 0);
    set_word(adrs, 28, 0);
}

fn set_keypair(adrs: &mut [u8; 32], v: u32) {
    set_word(adrs, 20, v);
}

fn copy_keypair(adrs: &mut [u8; 32], from: &[u8; 32]) {
    let mut i = 20;
    while i < 24 {
        adrs[i] = from[i];
        i += 1;
    }
}

// Also the tree height, for TREE and FORS_TREE addresses.
fn set_chain(adrs: &mut [u8; 32], v: u32) {
    set_word(adrs, 24, v);
}

// Also the tree index, for TREE, FORS_TREE and FORS_PRF addresses.
fn set_hash(adrs: &mut [u8; 32], v: u32) {
    set_word(adrs, 28, v);
}

// The 22-byte compressed address of the SHA2 sets.
fn compress(adrs: &[u8; 32]) -> [u8; 22] {
    let mut c = [0u8; 22];
    c[0] = adrs[3];
    let mut i = 0;
    while i < 8 {
        c[1 + i] = adrs[8 + i];
        i += 1;
    }
    c[9] = adrs[19];
    i = 0;
    while i < 12 {
        c[10 + i] = adrs[20 + i];
        i += 1;
    }
    c
}

// The 20-byte address of the tagged sets, five little-endian words: the layer
// and the type, the low and the high half of the tree, the key pair and the
// chain, the hash. Where two values share a word the first is the low half,
// and neither needs more than 16 bits.
fn tagged_address(adrs: &[u8; 32]) -> [u8; 20] {
    let from: [usize; 20] =
        [3, 2, 19, 18, 15, 14, 13, 12, 11, 10, 9, 8, 23, 22, 27, 26, 31, 30, 29, 28];
    let mut c = [0u8; 20];
    let mut i = 0;
    while i < 20 {
        c[i] = adrs[from[i]];
        i += 1;
    }
    c
}

// The hash of the tagged sets: BLAKE2s-256 of the length of the tag as a
// little-endian word, the tag, then the input.
fn tagged(tag: &[u8; 8]) -> Blake2s {
    let mut x = Blake2s::new();
    x.update(&[8, 0, 0, 0]);
    x.update(tag);
    x
}

// HMAC with BLAKE2s-256, for a key of up to 64 bytes. This is not the keyed
// mode that BLAKE2s has itself.
fn hmac_blake2s(key: &[u8], a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    let mut i = 0;
    while i < key.len() {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
        i += 1;
    }
    let mut x = Blake2s::new();
    x.update(&ipad);
    x.update(a);
    x.update(b);
    let inner = x.finalize();
    let mut y = Blake2s::new();
    y.update(&opad);
    y.update(&inner);
    y.finalize()
}

// The seeds, with the hash states that have already absorbed PK.seed
// (padded to a full block for SHA2 and BLAKE2s).
#[derive(Clone, Copy)]
struct State {
    p: Params,
    pk_seed: [u8; MAX_N],
    sk_seed: [u8; MAX_N],
    s256: Sha256,
    s512: Sha512,
    shake: Sponge,
    blake2s: Blake2s,
}

fn new_state(p: &Params, pk_seed: &[u8], sk_seed: &[u8]) -> State {
    let n = p.n;
    let mut st = State {
        p: *p,
        pk_seed: [0u8; MAX_N],
        sk_seed: [0u8; MAX_N],
        s256: Sha256::new(),
        s512: Sha512::new(),
        shake: Sponge::shake256(),
        blake2s: Blake2s::new(),
    };
    copy(&mut st.pk_seed[0..n], pk_seed);
    copy(&mut st.sk_seed[0..n], sk_seed);
    let zeros = [0u8; 128];
    st.s256.update(&pk_seed[0..n]);
    st.s256.update(&zeros[0..64 - n]);
    st.s512.update(&pk_seed[0..n]);
    st.s512.update(&zeros[0..128 - n]);
    st.shake.absorb(&pk_seed[0..n]);
    st.blake2s.update(&pk_seed[0..n]);
    st.blake2s.update(&zeros[0..64 - n]);
    st.blake2s.flush();
    st
}

/// F, H and T_l: hashes `m` under PK.seed and an address into `out[0..n]`.
/// The SHA2 sets of categories 3 and 5 use SHA-512 for everything but F.
fn thash(st: &State, adrs: &[u8; 32], m: &[u8], out: &mut [u8]) {
    let n = st.p.n;
    if st.p.hash == SHAKE {
        let mut x = st.shake;
        x.absorb(adrs);
        x.absorb(m);
        x.squeeze(&mut out[0..n]);
    } else if st.p.hash == BLAKE2S {
        let mut x = st.blake2s;
        x.update(adrs);
        x.update(m);
        let d = x.finalize();
        copy(&mut out[0..n], &d[0..n]);
    } else if st.p.hash == TAGGED {
        let tag = if m.len() == n {
            b"SLH-F/v0"
        } else if m.len() == 2 * n {
            b"SLH-H/v0"
        } else {
            b"SLH-T/v0"
        };
        let mut x = tagged(tag);
        x.update(&st.pk_seed[0..n]);
        x.update(&tagged_address(adrs));
        x.update(m);
        let d = x.finalize();
        copy(&mut out[0..n], &d[0..n]);
    } else if n == 16 || m.len() == n {
        let mut x = st.s256;
        x.update(&compress(adrs));
        x.update(m);
        let d = x.finalize();
        copy(&mut out[0..n], &d[0..n]);
    } else {
        let mut x = st.s512;
        x.update(&compress(adrs));
        x.update(m);
        let d = x.finalize();
        copy(&mut out[0..n], &d[0..n]);
    }
}

/// PRF: derives a secret n-byte value for an address into `out[0..n]`.
fn prf(st: &State, adrs: &[u8; 32], out: &mut [u8]) {
    let n = st.p.n;
    if st.p.hash == SHAKE {
        let mut x = st.shake;
        x.absorb(adrs);
        x.absorb(&st.sk_seed[0..n]);
        x.squeeze(&mut out[0..n]);
    } else if st.p.hash == BLAKE2S {
        let mut x = st.blake2s;
        x.update(adrs);
        x.update(&st.sk_seed[0..n]);
        let d = x.finalize();
        copy(&mut out[0..n], &d[0..n]);
    } else if st.p.hash == TAGGED {
        let mut x = tagged(b"SLH-P/v0");
        x.update(&st.pk_seed[0..n]);
        x.update(&tagged_address(adrs));
        x.update(&st.sk_seed[0..n]);
        let d = x.finalize();
        copy(&mut out[0..n], &d[0..n]);
    } else {
        let mut x = st.s256;
        x.update(&compress(adrs));
        x.update(&st.sk_seed[0..n]);
        let d = x.finalize();
        copy(&mut out[0..n], &d[0..n]);
    }
}

/// PRF_msg: the randomizer R, into `out[0..n]`.
fn prf_msg(p: &Params, sk_prf: &[u8], opt_rand: &[u8], m: &[u8], out: &mut [u8]) {
    let n = p.n;
    if p.hash == SHAKE {
        let mut x = Sponge::shake256();
        x.absorb(sk_prf);
        x.absorb(opt_rand);
        x.absorb(m);
        x.squeeze(&mut out[0..n]);
    } else if p.hash == BLAKE2S {
        let d = hmac_blake2s(sk_prf, opt_rand, m);
        copy(&mut out[0..n], &d[0..n]);
    } else if p.hash == TAGGED {
        let mut x = tagged(b"SLH-R/v0");
        x.update(sk_prf);
        x.update(opt_rand);
        x.update(m);
        let d = x.finalize();
        copy(&mut out[0..n], &d[0..n]);
    } else if n == 16 {
        let parts: [&[u8]; 2] = [opt_rand, m];
        let d = sha2::hmac_sha256(sk_prf, &parts);
        copy(&mut out[0..n], &d[0..n]);
    } else {
        let parts: [&[u8]; 2] = [opt_rand, m];
        let d = sha2::hmac_sha512(sk_prf, &parts);
        copy(&mut out[0..n], &d[0..n]);
    }
}

/// H_msg: the m-byte message digest, into `out[0..m]`.
fn h_msg(p: &Params, r: &[u8], pk_seed: &[u8], pk_root: &[u8], m: &[u8], out: &mut [u8]) {
    let n = p.n;
    if p.hash == SHAKE {
        let mut x = Sponge::shake256();
        x.absorb(r);
        x.absorb(pk_seed);
        x.absorb(pk_root);
        x.absorb(m);
        x.squeeze(&mut out[0..p.m]);
        return;
    }
    if p.hash == TAGGED {
        let mut x = tagged(b"SLH-D/v0");
        x.update(r);
        x.update(pk_seed);
        x.update(pk_root);
        x.update(m);
        let d = x.finalize();
        copy(&mut out[0..p.m], &d[0..p.m]);
        return;
    }
    // The MGF1 seed is R || PK.seed || Hash(R || PK.seed || PK.root || M).
    let mut seed = [0u8; 2 * MAX_N + 64];
    copy(&mut seed[0..n], r);
    copy(&mut seed[n..2 * n], pk_seed);
    if p.hash == BLAKE2S {
        let mut x = Blake2s::new();
        x.update(r);
        x.update(pk_seed);
        x.update(pk_root);
        x.update(m);
        let d = x.finalize();
        copy(&mut seed[2 * n..2 * n + 32], &d);
        // One block of MGF1, the one with counter 0, is enough for m = 30.
        let mut y = Blake2s::new();
        y.update(&seed[0..2 * n + 32]);
        y.update(&[0, 0, 0, 0]);
        let d = y.finalize();
        copy(&mut out[0..p.m], &d[0..p.m]);
    } else if n == 16 {
        let mut x = Sha256::new();
        x.update(r);
        x.update(pk_seed);
        x.update(pk_root);
        x.update(m);
        let d = x.finalize();
        copy(&mut seed[2 * n..2 * n + 32], &d);
        sha2::mgf1_sha256(&seed[0..2 * n + 32], &mut out[0..p.m]);
    } else {
        let mut x = Sha512::new();
        x.update(r);
        x.update(pk_seed);
        x.update(pk_root);
        x.update(m);
        let d = x.finalize();
        copy(&mut seed[2 * n..2 * n + 64], &d);
        sha2::mgf1_sha512(&seed[0..2 * n + 64], &mut out[0..p.m]);
    }
}

/// Algorithm 4, base_2^b: reads `out.len()` b-bit digits from x. b <= 14.
fn base_2b(x: &[u8], b: usize, out: &mut [u32]) {
    let mask = (1u32 << b as u32) - 1;
    let mut pos = 0;
    let mut bits = 0;
    let mut total = 0u32;
    let mut i = 0;
    while i < out.len() {
        while bits < b {
            // At most 13 pending bits matter, so 16 are plenty to keep.
            total = ((total & 0xffff) << 8) | (x[pos] as u32);
            pos += 1;
            bits += 8;
        }
        bits -= b;
        out[i] = (total >> bits as u32) & mask;
        i += 1;
    }
}

/// Algorithm 5, chain: applies F `steps` times to x, starting at step i.
fn chain(st: &State, x: &[u8], i: u32, steps: u32, adrs: &mut [u8; 32], out: &mut [u8]) {
    let n = st.p.n;
    let mut t = [0u8; MAX_N];
    copy(&mut t[0..n], x);
    let mut j = i;
    while j < i + steps {
        set_hash(adrs, j);
        let prev = t;
        thash(st, adrs, &prev[0..n], &mut t[0..n]);
        j += 1;
    }
    copy(&mut out[0..n], &t[0..n]);
}

// The base-16 digits of an n-byte message followed by its checksum
// (Algorithm 7, lines 1 to 9).
fn wots_digits(p: &Params, m: &[u8]) -> [u32; MAX_LEN] {
    let n = p.n;
    let mut d = [0u32; MAX_LEN];
    let mut csum = 0u32;
    let mut i = 0;
    while i < n {
        d[2 * i] = (m[i] >> 4) as u32;
        d[2 * i + 1] = (m[i] & 15) as u32;
        csum += (W - 1 - d[2 * i]) + (W - 1 - d[2 * i + 1]);
        i += 1;
    }
    // csum < 2^12, so it is exactly three digits.
    d[2 * n] = (csum >> 8) & 15;
    d[2 * n + 1] = (csum >> 4) & 15;
    d[2 * n + 2] = csum & 15;
    d
}

/// Algorithm 6, wots_pkGen. The address has type WOTS_HASH and the key
/// pair set.
fn wots_pkgen(st: &State, adrs: &mut [u8; 32], out: &mut [u8]) {
    let n = st.p.n;
    let len = st.p.wots_len();
    let mut sk_adrs = *adrs;
    set_type_and_clear(&mut sk_adrs, WOTS_PRF);
    copy_keypair(&mut sk_adrs, adrs);
    let mut tmp = [0u8; MAX_LEN * MAX_N];
    let mut sk = [0u8; MAX_N];
    let mut i = 0;
    while i < len {
        set_chain(&mut sk_adrs, i as u32);
        prf(st, &sk_adrs, &mut sk[0..n]);
        set_chain(adrs, i as u32);
        chain(st, &sk[0..n], 0, W - 1, adrs, &mut tmp[i * n..(i + 1) * n]);
        i += 1;
    }
    let mut pk_adrs = *adrs;
    set_type_and_clear(&mut pk_adrs, WOTS_PK);
    copy_keypair(&mut pk_adrs, adrs);
    thash(st, &pk_adrs, &tmp[0..len * n], out);
}

/// Algorithm 7, wots_sign. Writes len * n bytes to `sig`.
fn wots_sign(st: &State, m: &[u8], adrs: &mut [u8; 32], sig: &mut [u8]) {
    let n = st.p.n;
    let len = st.p.wots_len();
    let digits = wots_digits(&st.p, m);
    let mut sk_adrs = *adrs;
    set_type_and_clear(&mut sk_adrs, WOTS_PRF);
    copy_keypair(&mut sk_adrs, adrs);
    let mut sk = [0u8; MAX_N];
    let mut i = 0;
    while i < len {
        set_chain(&mut sk_adrs, i as u32);
        prf(st, &sk_adrs, &mut sk[0..n]);
        set_chain(adrs, i as u32);
        chain(st, &sk[0..n], 0, digits[i], adrs, &mut sig[i * n..(i + 1) * n]);
        i += 1;
    }
}

/// Algorithm 8, wots_pkFromSig.
fn wots_pk_from_sig(st: &State, sig: &[u8], m: &[u8], adrs: &mut [u8; 32], out: &mut [u8]) {
    let n = st.p.n;
    let len = st.p.wots_len();
    let digits = wots_digits(&st.p, m);
    let mut tmp = [0u8; MAX_LEN * MAX_N];
    let mut i = 0;
    while i < len {
        set_chain(adrs, i as u32);
        chain(
            st,
            &sig[i * n..(i + 1) * n],
            digits[i],
            W - 1 - digits[i],
            adrs,
            &mut tmp[i * n..(i + 1) * n],
        );
        i += 1;
    }
    let mut pk_adrs = *adrs;
    set_type_and_clear(&mut pk_adrs, WOTS_PK);
    copy_keypair(&mut pk_adrs, adrs);
    thash(st, &pk_adrs, &tmp[0..len * n], out);
}

/// Algorithms 9 and 15, xmss_node and fors_node, for the root of a whole
/// tree: one pass over the leaves with a stack of pending left nodes. On
/// the way it writes the authentication path of leaf `target` to `auth`
/// (height * n bytes), which is Algorithm 10 lines 1 to 4 and Algorithm 16
/// lines 5 to 8.
///
/// For an XMSS tree the address has the layer and tree set. For a FORS
/// tree it has type FORS_TREE and the key pair set, and `base` is the
/// index of the tree's first leaf among all the FORS leaves.
fn tree_root(
    st: &State,
    fors: bool,
    height: usize,
    base: u32,
    target: u32,
    adrs: &[u8; 32],
    auth: &mut [u8],
    root: &mut [u8],
) {
    let n = st.p.n;
    let mut node_adrs = *adrs;
    if !fors {
        set_type_and_clear(&mut node_adrs, TREE);
    }
    let mut stack = [0u8; MAX_HEIGHT * MAX_N];
    let mut node = [0u8; MAX_N];
    let mut pair = [0u8; 2 * MAX_N];
    let leaves = 1u32 << height as u32;
    let mut i = 0u32;
    while i < leaves {
        if fors {
            let mut sk_adrs = *adrs;
            set_type_and_clear(&mut sk_adrs, FORS_PRF);
            copy_keypair(&mut sk_adrs, adrs);
            set_hash(&mut sk_adrs, base + i);
            let mut sk = [0u8; MAX_N];
            prf(st, &sk_adrs, &mut sk[0..n]);
            set_chain(&mut node_adrs, 0);
            set_hash(&mut node_adrs, base + i);
            thash(st, &node_adrs, &sk[0..n], &mut node[0..n]);
        } else {
            let mut leaf_adrs = *adrs;
            set_type_and_clear(&mut leaf_adrs, WOTS_HASH);
            set_keypair(&mut leaf_adrs, i);
            wots_pkgen(st, &mut leaf_adrs, &mut node[0..n]);
        }
        // `node` is node `idx` at height `lvl`. A left node waits on the
        // stack; a right node is hashed with its waiting sibling.
        let mut lvl = 0;
        let mut idx = i;
        let mut climbing = true;
        while climbing && lvl < height {
            if (idx ^ 1) == (target >> lvl as u32) {
                copy(&mut auth[lvl * n..(lvl + 1) * n], &node[0..n]);
            }
            if idx & 1 == 0 {
                copy(&mut stack[lvl * MAX_N..lvl * MAX_N + n], &node[0..n]);
                climbing = false;
            } else {
                copy(&mut pair[0..n], &stack[lvl * MAX_N..lvl * MAX_N + n]);
                copy(&mut pair[n..2 * n], &node[0..n]);
                lvl += 1;
                idx >>= 1;
                set_chain(&mut node_adrs, lvl as u32);
                set_hash(&mut node_adrs, (base >> lvl as u32) + idx);
                thash(st, &node_adrs, &pair[0..2 * n], &mut node[0..n]);
            }
        }
        i += 1;
    }
    // The last leaf climbs all the way up.
    copy(&mut root[0..n], &node[0..n]);
}

// Hashes a node up an authentication path (Algorithm 11 lines 6 to 16 and
// Algorithm 17 lines 7 to 19). `node` is node `index` at height 0 on
// entry and the root on return.
fn climb(
    st: &State,
    node: &mut [u8; MAX_N],
    index: u32,
    auth: &[u8],
    height: usize,
    adrs: &mut [u8; 32],
) {
    let n = st.p.n;
    let mut pair = [0u8; 2 * MAX_N];
    let mut idx = index;
    let mut j = 0;
    while j < height {
        if idx & 1 == 0 {
            copy(&mut pair[0..n], &node[0..n]);
            copy(&mut pair[n..2 * n], &auth[j * n..(j + 1) * n]);
        } else {
            copy(&mut pair[0..n], &auth[j * n..(j + 1) * n]);
            copy(&mut pair[n..2 * n], &node[0..n]);
        }
        idx >>= 1;
        set_chain(adrs, (j + 1) as u32);
        set_hash(adrs, idx);
        thash(st, adrs, &pair[0..2 * n], &mut node[0..n]);
        j += 1;
    }
}

/// Algorithm 10, xmss_sign. Writes (len + h') * n bytes to `sig`, and the
/// root of the tree to `root`. The address has the layer and tree set.
fn xmss_sign(st: &State, m: &[u8], idx: u32, adrs: &[u8; 32], sig: &mut [u8], root: &mut [u8]) {
    let n = st.p.n;
    let len = st.p.wots_len();
    let hp = st.p.hp;
    tree_root(st, false, hp, 0, idx, adrs, &mut sig[len * n..(len + hp) * n], root);
    let mut wots_adrs = *adrs;
    set_type_and_clear(&mut wots_adrs, WOTS_HASH);
    set_keypair(&mut wots_adrs, idx);
    wots_sign(st, m, &mut wots_adrs, &mut sig[0..len * n]);
}

/// Algorithm 11, xmss_pkFromSig.
fn xmss_pk_from_sig(
    st: &State,
    idx: u32,
    sig: &[u8],
    m: &[u8],
    adrs: &[u8; 32],
    out: &mut [u8; MAX_N],
) {
    let n = st.p.n;
    let len = st.p.wots_len();
    let hp = st.p.hp;
    let mut a = *adrs;
    set_type_and_clear(&mut a, WOTS_HASH);
    set_keypair(&mut a, idx);
    wots_pk_from_sig(st, &sig[0..len * n], m, &mut a, &mut out[0..n]);
    set_type_and_clear(&mut a, TREE);
    climb(st, out, idx, &sig[len * n..(len + hp) * n], hp, &mut a);
}

/// Algorithm 12, ht_sign. Writes d * (len + h') * n bytes to `sig`.
fn ht_sign(st: &State, m: &[u8], idx_tree: u64, idx_leaf: u32, sig: &mut [u8]) {
    let n = st.p.n;
    let hp = st.p.hp;
    let xl = st.p.xmss_len();
    let mut adrs = [0u8; 32];
    let mut root = [0u8; MAX_N];
    copy(&mut root[0..n], m);
    let mut tree = idx_tree;
    let mut leaf = idx_leaf;
    let mut j = 0;
    while j < st.p.d {
        set_layer(&mut adrs, j as u32);
        set_tree(&mut adrs, tree);
        // Each layer signs the root of the tree below it.
        let msg = root;
        xmss_sign(st, &msg[0..n], leaf, &adrs, &mut sig[j * xl..(j + 1) * xl], &mut root[0..n]);
        leaf = (tree & ((1u64 << hp as u32) - 1)) as u32;
        tree >>= hp as u32;
        j += 1;
    }
}

/// Algorithm 13, ht_verify.
fn ht_verify(
    st: &State,
    m: &[u8],
    sig: &[u8],
    idx_tree: u64,
    idx_leaf: u32,
    pk_root: &[u8],
) -> bool {
    let n = st.p.n;
    let hp = st.p.hp;
    let xl = st.p.xmss_len();
    let mut adrs = [0u8; 32];
    let mut node = [0u8; MAX_N];
    copy(&mut node[0..n], m);
    let mut tree = idx_tree;
    let mut leaf = idx_leaf;
    let mut j = 0;
    while j < st.p.d {
        set_layer(&mut adrs, j as u32);
        set_tree(&mut adrs, tree);
        let msg = node;
        xmss_pk_from_sig(st, leaf, &sig[j * xl..(j + 1) * xl], &msg[0..n], &adrs, &mut node);
        leaf = (tree & ((1u64 << hp as u32) - 1)) as u32;
        tree >>= hp as u32;
        j += 1;
    }
    let mut diff = 0u8;
    let mut i = 0;
    while i < n {
        diff |= node[i] ^ pk_root[i];
        i += 1;
    }
    diff == 0
}

/// Algorithm 16, fors_sign. Writes k * (a + 1) * n bytes to `sig`. The
/// address has type FORS_TREE and the key pair set.
fn fors_sign(st: &State, md: &[u8], adrs: &[u8; 32], sig: &mut [u8]) {
    let n = st.p.n;
    let a = st.p.a;
    let k = st.p.k;
    let mut indices = [0u32; MAX_K];
    base_2b(md, a, &mut indices[0..k]);
    let mut root = [0u8; MAX_N];
    let mut i = 0;
    while i < k {
        let off = i * (a + 1) * n;
        let base = (i as u32) << a as u32;
        // Algorithm 14, fors_skGen.
        let mut sk_adrs = *adrs;
        set_type_and_clear(&mut sk_adrs, FORS_PRF);
        copy_keypair(&mut sk_adrs, adrs);
        set_hash(&mut sk_adrs, base + indices[i]);
        prf(st, &sk_adrs, &mut sig[off..off + n]);
        tree_root(
            st,
            true,
            a,
            base,
            indices[i],
            adrs,
            &mut sig[off + n..off + (a + 1) * n],
            &mut root[0..n],
        );
        i += 1;
    }
}

/// Algorithm 17, fors_pkFromSig.
fn fors_pk_from_sig(st: &State, sig: &[u8], md: &[u8], adrs: &[u8; 32], out: &mut [u8]) {
    let n = st.p.n;
    let a = st.p.a;
    let k = st.p.k;
    let mut indices = [0u32; MAX_K];
    base_2b(md, a, &mut indices[0..k]);
    let mut roots = [0u8; MAX_K * MAX_N];
    let mut node_adrs = *adrs;
    let mut node = [0u8; MAX_N];
    let mut i = 0;
    while i < k {
        let off = i * (a + 1) * n;
        let index = ((i as u32) << a as u32) + indices[i];
        set_chain(&mut node_adrs, 0);
        set_hash(&mut node_adrs, index);
        thash(st, &node_adrs, &sig[off..off + n], &mut node[0..n]);
        climb(st, &mut node, index, &sig[off + n..off + (a + 1) * n], a, &mut node_adrs);
        copy(&mut roots[i * n..(i + 1) * n], &node[0..n]);
        i += 1;
    }
    let mut pk_adrs = *adrs;
    set_type_and_clear(&mut pk_adrs, FORS_ROOTS);
    copy_keypair(&mut pk_adrs, adrs);
    thash(st, &pk_adrs, &roots[0..k * n], out);
}

// Splits the message digest into the FORS message length, the tree index
// and the leaf index (Algorithm 19 lines 7 to 12).
fn split_digest(p: &Params, digest: &[u8]) -> (usize, u64, u32) {
    let md_len = (p.k * p.a + 7) / 8;
    let tree_bits = p.h - p.hp;
    let tree_len = (tree_bits + 7) / 8;
    let leaf_len = (p.hp + 7) / 8;
    let mut tree = 0u64;
    let mut i = 0;
    while i < tree_len {
        tree = (tree << 8) | (digest[md_len + i] as u64);
        i += 1;
    }
    if tree_bits < 64 {
        tree &= (1u64 << tree_bits as u32) - 1;
    }
    let mut leaf = 0u32;
    i = 0;
    while i < leaf_len {
        leaf = (leaf << 8) | (digest[md_len + tree_len + i] as u32);
        i += 1;
    }
    leaf &= (1u32 << p.hp as u32) - 1;
    (md_len, tree, leaf)
}

/// Algorithm 18, slh_keygen_internal. Returns (SK, PK), or None if a seed
/// is not n bytes long.
pub fn slh_keygen_internal(
    p: &Params,
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
) -> Option<(Vec<u8>, Vec<u8>)> {
    let n = p.n;
    if sk_seed.len() != n || sk_prf.len() != n || pk_seed.len() != n {
        return None;
    }
    let st = new_state(p, pk_seed, sk_seed);
    let mut adrs = [0u8; 32];
    set_layer(&mut adrs, (p.d - 1) as u32);
    let mut auth = [0u8; MAX_HEIGHT * MAX_N];
    let mut root = [0u8; MAX_N];
    tree_root(&st, false, p.hp, 0, 0, &adrs, &mut auth[0..p.hp * n], &mut root[0..n]);
    let mut sk = vec![0u8; 4 * n];
    let mut pk = vec![0u8; 2 * n];
    copy(&mut sk[0..n], sk_seed);
    copy(&mut sk[n..2 * n], sk_prf);
    copy(&mut sk[2 * n..3 * n], pk_seed);
    copy(&mut sk[3 * n..4 * n], &root[0..n]);
    copy(&mut pk[0..n], pk_seed);
    copy(&mut pk[n..2 * n], &root[0..n]);
    Some((sk, pk))
}

/// Algorithm 19, slh_sign_internal. With `addrnd` None the signature is
/// deterministic (opt_rand is PK.seed). Returns None if the key or the
/// randomness has the wrong length.
pub fn slh_sign_internal(
    p: &Params,
    m: &[u8],
    sk: &[u8],
    addrnd: Option<&[u8]>,
) -> Option<Vec<u8>> {
    let n = p.n;
    if sk.len() != 4 * n {
        return None;
    }
    let sk_seed = &sk[0..n];
    let sk_prf = &sk[n..2 * n];
    let pk_seed = &sk[2 * n..3 * n];
    let pk_root = &sk[3 * n..4 * n];
    let opt_rand = match addrnd {
        Some(r) => r,
        None => pk_seed,
    };
    if opt_rand.len() != n {
        return None;
    }
    let st = new_state(p, pk_seed, sk_seed);
    let mut sig = vec![0u8; p.sig_len()];

    let mut r = [0u8; MAX_N];
    prf_msg(p, sk_prf, opt_rand, m, &mut r[0..n]);
    copy(&mut sig[0..n], &r[0..n]);

    let mut digest = [0u8; 64];
    h_msg(p, &r[0..n], pk_seed, pk_root, m, &mut digest[0..p.m]);
    let (md_len, idx_tree, idx_leaf) = split_digest(p, &digest);
    let md = &digest[0..md_len];

    let mut adrs = [0u8; 32];
    set_tree(&mut adrs, idx_tree);
    set_type_and_clear(&mut adrs, FORS_TREE);
    set_keypair(&mut adrs, idx_leaf);
    let fors_end = n + p.fors_len();
    fors_sign(&st, md, &adrs, &mut sig[n..fors_end]);
    let mut pk_fors = [0u8; MAX_N];
    fors_pk_from_sig(&st, &sig[n..fors_end], md, &adrs, &mut pk_fors[0..n]);

    let sig_len = p.sig_len();
    ht_sign(&st, &pk_fors[0..n], idx_tree, idx_leaf, &mut sig[fors_end..sig_len]);
    Some(sig)
}

/// Algorithm 20, slh_verify_internal.
pub fn slh_verify_internal(p: &Params, m: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    let n = p.n;
    if pk.len() != 2 * n || sig.len() != p.sig_len() {
        return false;
    }
    let pk_seed = &pk[0..n];
    let pk_root = &pk[n..2 * n];
    let zeros = [0u8; MAX_N];
    let st = new_state(p, pk_seed, &zeros[0..n]);

    let mut digest = [0u8; 64];
    h_msg(p, &sig[0..n], pk_seed, pk_root, m, &mut digest[0..p.m]);
    let (md_len, idx_tree, idx_leaf) = split_digest(p, &digest);
    let md = &digest[0..md_len];

    let mut adrs = [0u8; 32];
    set_tree(&mut adrs, idx_tree);
    set_type_and_clear(&mut adrs, FORS_TREE);
    set_keypair(&mut adrs, idx_leaf);
    let fors_end = n + p.fors_len();
    let mut pk_fors = [0u8; MAX_N];
    fors_pk_from_sig(&st, &sig[n..fors_end], md, &adrs, &mut pk_fors[0..n]);
    ht_verify(&st, &pk_fors[0..n], &sig[fors_end..sig.len()], idx_tree, idx_leaf, pk_root)
}

// The message that is really signed: a domain byte (0 pure, 1 pre-hash),
// the context length, the context, and then `tail` and `body`.
fn wrap_message(domain: u8, ctx: &[u8], tail: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(domain);
    out.push(ctx.len() as u8);
    let mut i = 0;
    while i < ctx.len() {
        out.push(ctx[i]);
        i += 1;
    }
    i = 0;
    while i < tail.len() {
        out.push(tail[i]);
        i += 1;
    }
    i = 0;
    while i < body.len() {
        out.push(body[i]);
        i += 1;
    }
    out
}

// The DER-encoded OID of a pre-hash function followed by the digest of m
// (Algorithm 23 lines 8 to 23). Returns None for an unknown function.
fn oid_and_digest(ph: u32, m: &[u8]) -> Option<Vec<u8>> {
    // 2.16.840.1.101.3.4.2.x; only the last byte differs.
    let prefix: [u8; 10] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];
    let mut d = [0u8; 64];
    let mut d_len = 64;
    let last;
    if ph == PH_SHA2_256 {
        let h = sha2::sha256(m);
        copy(&mut d[0..32], &h);
        d_len = 32;
        last = 0x01;
    } else if ph == PH_SHA2_512 {
        d = sha2::sha512(m);
        last = 0x03;
    } else if ph == PH_SHA3_256 {
        let h = sha3::sha3_256(m);
        copy(&mut d[0..32], &h);
        d_len = 32;
        last = 0x08;
    } else if ph == PH_SHA3_512 {
        d = sha3::sha3_512(m);
        last = 0x0a;
    } else if ph == PH_SHAKE128 {
        sha3::shake128(m, &mut d[0..32]);
        d_len = 32;
        last = 0x0b;
    } else if ph == PH_SHAKE256 {
        sha3::shake256(m, &mut d);
        last = 0x0c;
    } else {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < 10 {
        out.push(prefix[i]);
        i += 1;
    }
    out.push(last);
    i = 0;
    while i < d_len {
        out.push(d[i]);
        i += 1;
    }
    Some(out)
}

/// Algorithm 22, slh_sign, with the randomness supplied by the caller
/// (None for the deterministic variant). Returns None if the context is
/// longer than 255 bytes or the key is malformed.
pub fn slh_sign(
    p: &Params,
    m: &[u8],
    ctx: &[u8],
    sk: &[u8],
    addrnd: Option<&[u8]>,
) -> Option<Vec<u8>> {
    if ctx.len() > 255 {
        return None;
    }
    let mp = wrap_message(0, ctx, &m[0..0], m);
    slh_sign_internal(p, &mp, sk, addrnd)
}

/// Algorithm 24, slh_verify.
pub fn slh_verify(p: &Params, m: &[u8], sig: &[u8], ctx: &[u8], pk: &[u8]) -> bool {
    if ctx.len() > 255 {
        return false;
    }
    let mp = wrap_message(0, ctx, &m[0..0], m);
    slh_verify_internal(p, &mp, sig, pk)
}

/// Algorithm 23, hash_slh_sign, with the randomness supplied by the
/// caller. `ph` is one of the PH_ constants.
pub fn hash_slh_sign(
    p: &Params,
    m: &[u8],
    ctx: &[u8],
    ph: u32,
    sk: &[u8],
    addrnd: Option<&[u8]>,
) -> Option<Vec<u8>> {
    if ctx.len() > 255 {
        return None;
    }
    match oid_and_digest(ph, m) {
        Some(od) => {
            let mp = wrap_message(1, ctx, &od, &m[0..0]);
            slh_sign_internal(p, &mp, sk, addrnd)
        }
        None => None,
    }
}

/// Algorithm 25, hash_slh_verify.
pub fn hash_slh_verify(p: &Params, m: &[u8], sig: &[u8], ctx: &[u8], ph: u32, pk: &[u8]) -> bool {
    if ctx.len() > 255 {
        return false;
    }
    match oid_and_digest(ph, m) {
        Some(od) => {
            let mp = wrap_message(1, ctx, &od, &m[0..0]);
            slh_verify_internal(p, &mp, sig, pk)
        }
        None => false,
    }
}
