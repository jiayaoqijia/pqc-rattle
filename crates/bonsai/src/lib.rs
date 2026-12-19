// Bonsai, also called ZPQ-B2SB-160: the hash-based signatures of Zcash's
// post-quantum transparent outputs (ZIP 273 and ZIP 274). Key generation,
// signing and verification, for regular and custody keys.
//
// Written from docs/spec.md of version 0.4.0
// (https://github.com/valargroup/bonsai, commit 3ce1dfa, Apache-2.0). The
// canonical check follows src/canonical.rs there. Earlier versions make other
// keys and signatures from the same inputs, with the same lengths.
//
// The scheme is close to SLH-DSA, with nodes of 20 bytes: a FORS signature
// under three layers of trees of height 8, 8 and 16. Its one-time signatures
// have no checksum. The signer looks for a counter that gives digits of a
// fixed sum instead.
//
// A key is worn out after 2^21 signatures if it is regular, and after 2^28 if
// it is a custody key. Nothing here counts them: that is up to the caller.
//
// Plain loops and fixed-size arrays only, so the file builds with both
// rustc and the Rattle Rust dialect.

use blake2::Blake2b;
use blake2::Blake2s;

// Bytes in a node, a seed and the randomizer.
const N: usize = 20;

// FORS trees, and their height.
const K: usize = 18;
const A: usize = 10;

// The layers of trees from the bottom: their heights, and the heights of the
// parts that a regular key builds.
const LAYERS: usize = 3;
const HEIGHTS: [usize; LAYERS] = [8, 8, 16];
const LIVE: [usize; LAYERS] = [7, 7, 9];

// The bits of a position that name a leaf which a regular key doesn't build.
const PRUNED: u32 = 0xfe008080;

// A one-time signature has this many chains of 7 steps, and the digits where
// it enters them add up to SUM.
const CHAINS: usize = 53;
const STEPS: u32 = 7;
const SUM: u32 = 232;

const FORS_LEN: usize = K * (A + 1) * N;
const WOTS_LEN: usize = 4 + CHAINS * N;

/// Bytes in the secret that a key is made from.
pub const SECRET_LEN: usize = 40;
/// Bytes in the public seed.
pub const SEED_LEN: usize = N;
/// Bytes in a public key: the public seed, then the root.
pub const PK_LEN: usize = 2 * N;
/// Bytes in a secret key: the mode, the secret, then the public key. The
/// specification has no format for it; this one is ours.
pub const SK_LEN: usize = 1 + SECRET_LEN + PK_LEN;
/// Bytes in a signature.
pub const SIG_LEN: usize = N + FORS_LEN + LAYERS * WOTS_LEN + (8 + 8 + 16) * N;

/// The mode of a key that builds 2^9 of the 2^16 leaves of the top tree. Good
/// for 2^21 signatures.
pub const REGULAR: u8 = 0;
/// The mode of a key that builds all of them. Good for 2^28 signatures.
pub const CUSTODY: u8 = 1;

// BLAKE2 personalizations.
const MSG: [u8; 16] = *b"ZPQMSGv1\0\0\0\0\0\0\0\0";
const DGS: [u8; 16] = *b"ZPQDGSv1\0\0\0\0\0\0\0\0";
const RND: [u8; 16] = *b"ZPQRNDv1\0\0\0\0\0\0\0\0";
const PRN: [u8; 16] = *b"ZPQPRNv1\0\0\0\0\0\0\0\0";
const WOT: [u8; 8] = *b"ZPQWOTv1";

// Address types.
const WOTS_HASH: u8 = 0;
const WOTS_PK: u8 = 1;
const TREE: u8 = 2;
const FORS_TREE: u8 = 3;
const FORS_ROOTS: u8 = 4;
const WOTS_PRF: u8 = 5;
const FORS_PRF: u8 = 6;

fn copy(dst: &mut [u8], src: &[u8]) {
    let mut i = 0;
    while i < dst.len() {
        dst[i] = src[i];
        i += 1;
    }
}

fn node(x: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    copy(&mut out, &x[0..N]);
    out
}

fn be32(v: u32) -> [u8; 4] {
    [(v >> 24) as u8, (v >> 16) as u8, (v >> 8) as u8, v as u8]
}

// `len` bits from bit `at` of x, where bit 0 is the highest of x[0]. At most
// 16 bits, and x has two more bytes after the one that bit `at` is in.
fn bits(x: &[u8], at: usize, len: usize) -> u32 {
    let i = at / 8;
    let w = ((x[i] as u32) << 16) | ((x[i + 1] as u32) << 8) | (x[i + 2] as u32);
    (w >> (24 - at % 8 - len) as u32) & ((1u32 << len as u32) - 1)
}

// A leaf of one of the trees.
#[derive(Clone, Copy)]
struct Place {
    layer: usize,
    tree: u32,
    leaf: u32,
}

/// The place in `layer` that the index of a node there stands for.
fn place(layer: usize, index: u32) -> Place {
    let h = HEIGHTS[layer] as u32;
    Place { layer: layer, tree: index >> h, leaf: index & ((1u32 << h) - 1) }
}

// A 22-byte address is the layer (1 byte), the tree (8), the type (1), then
// three 4-byte words whose meaning depends on the type.

fn set_word(adrs: &mut [u8; 22], at: usize, v: u32) {
    adrs[at] = (v >> 24) as u8;
    adrs[at + 1] = (v >> 16) as u8;
    adrs[at + 2] = (v >> 8) as u8;
    adrs[at + 3] = v as u8;
}

fn address(p: Place, kind: u8, a: u32, b: u32, c: u32) -> [u8; 22] {
    let mut adrs = [0u8; 22];
    adrs[0] = p.layer as u8;
    set_word(&mut adrs, 5, p.tree);
    adrs[9] = kind;
    set_word(&mut adrs, 10, a);
    set_height(&mut adrs, b);
    set_index(&mut adrs, c);
    adrs
}

// Also the chain, for WOTS_HASH addresses.
fn set_height(adrs: &mut [u8; 22], v: u32) {
    set_word(adrs, 14, v);
}

// Also the step, for WOTS_HASH addresses.
fn set_index(adrs: &mut [u8; 22], v: u32) {
    set_word(adrs, 18, v);
}

// The hash states that have already absorbed the public seed. For nodes it is
// filled up to a whole block.
#[derive(Clone, Copy)]
struct Hashes {
    narrow: Blake2s,
    wide: Blake2b,
    digits: Blake2s,
}

fn hashes(pk_seed: &[u8]) -> Hashes {
    let zeros = [0u8; 108];
    let mut narrow = Blake2s::new();
    narrow.update(&pk_seed[0..N]);
    narrow.update(&zeros[0..44]);
    narrow.flush();
    let mut wide = Blake2b::new();
    wide.update(&pk_seed[0..N]);
    wide.update(&zeros);
    wide.flush();
    let mut digits = Blake2s::personal(&WOT);
    digits.update(&pk_seed[0..N]);
    Hashes { narrow: narrow, wide: wide, digits: digits }
}

impl Hashes {
    /// F: a step of a chain, a leaf of a FORS tree, or a secret value.
    fn f(&self, adrs: &[u8; 22], x: &[u8]) -> [u8; N] {
        let mut c = self.narrow;
        c.update(adrs);
        c.update(&x[0..N]);
        node(&c.finalize())
    }

    /// H: the parent of two nodes.
    fn h(&self, adrs: &[u8; 22], left: &[u8], right: &[u8]) -> [u8; N] {
        let mut c = self.narrow;
        c.update(adrs);
        c.update(&left[0..N]);
        c.update(&right[0..N]);
        node(&c.finalize())
    }

    /// T: the roots of the FORS trees, or the ends of the chains of a key.
    fn t(&self, adrs: &[u8; 22], nodes: &[u8]) -> [u8; N] {
        let mut c = self.wide;
        c.update(adrs);
        c.update(nodes);
        node(&c.finalize())
    }

    /// The state that the digits of `signed` under the one-time key at `p`
    /// are made from, before the counter.
    fn digit_state(&self, p: Place, signed: &[u8; N]) -> Blake2s {
        let mut c = self.digits;
        c.update(&address(p, WOTS_HASH, p.leaf, 0, 0));
        c.update(signed);
        c
    }
}

/// The digits for a counter, or None if it doesn't qualify: the first bit of
/// the hash has to be zero, and the digits have to add up to SUM.
fn digits(state: &Blake2s, counter: u32) -> Option<[u32; CHAINS]> {
    let mut c = *state;
    c.update(&be32(counter));
    let g = c.finalize();
    let mut d = [0u32; CHAINS];
    let mut sum = 0;
    let mut i = 0;
    while i < CHAINS {
        d[i] = bits(&g, 1 + 3 * i, 3);
        sum += d[i];
        i += 1;
    }
    if g[0] >= 128 || sum != SUM {
        return None;
    }
    Some(d)
}

/// Goes along a chain from step `from` to step `to`.
fn chain(h: &Hashes, p: Place, chain: usize, x: &[u8], from: u32, to: u32) -> [u8; N] {
    let mut adrs = address(p, WOTS_HASH, p.leaf, chain as u32, 0);
    let mut v = node(x);
    let mut s = from;
    while s < to {
        set_index(&mut adrs, s);
        v = h.f(&adrs, &v);
        s += 1;
    }
    v
}

/// Goes up from a node to the root of its tree along `path`. `adrs` is the
/// address of the tree's nodes, and `index` the place of the node among all
/// of height 0.
fn climb(h: &Hashes, from: [u8; N], index: u32, path: &[u8], height: usize, adrs: &mut [u8; 22]) -> [u8; N] {
    let mut x = from;
    let mut i = index;
    let mut j = 0;
    while j < height {
        let sibling = &path[j * N..(j + 1) * N];
        set_height(adrs, (j + 1) as u32);
        set_index(adrs, i >> 1);
        x = if i & 1 == 0 { h.h(adrs, &x, sibling) } else { h.h(adrs, sibling, &x) };
        i >>= 1;
        j += 1;
    }
    x
}

/// M', the message with its context, which is at most 255 bytes long.
fn absorb(c: &mut Blake2b, msg: &[u8], ctx: &[u8]) {
    c.update(&[0, ctx.len() as u8]);
    c.update(ctx);
    c.update(msg);
}

// The leaf to open in each FORS tree, and the position: the index, among all
// the leaves at the bottom, of the one that signs the FORS key.
struct Digest {
    leaves: [u32; K],
    position: u32,
}

fn digest(pk: &[u8], msg: &[u8], ctx: &[u8], r: &[u8]) -> Digest {
    let mut c = Blake2b::personal(&MSG);
    c.update(r);
    c.update(pk);
    absorb(&mut c, msg, ctx);
    let i = c.finalize();
    let mut c = Blake2b::personal(&DGS);
    c.update(r);
    c.update(&pk[0..N]);
    c.update(&i);
    let d = c.finalize();
    let mut leaves = [0u32; K];
    let mut t = 0;
    while t < K {
        leaves[t] = bits(&d, t * A, A);
        t += 1;
    }
    Digest { leaves: leaves, position: (bits(&d, K * A, 16) << 16) | bits(&d, K * A + 16, 16) }
}

// Where the parts of layer `layer` start in a signature: its counter and
// chain values, then its path.
fn layer_at(layer: usize) -> usize {
    let mut at = N + FORS_LEN;
    let mut l = 0;
    while l < layer {
        at += WOTS_LEN + HEIGHTS[l] * N;
        l += 1;
    }
    at
}

/// Whether the signature leads to the root in the public key. With `smallest`
/// set, also whether each counter is the smallest that qualifies.
fn check(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8], smallest: bool) -> bool {
    if pk.len() != PK_LEN || ctx.len() > 255 || sig.len() != SIG_LEN {
        return false;
    }
    let h = hashes(&pk[0..N]);
    let d = digest(pk, msg, ctx, &sig[0..N]);

    let p = place(0, d.position);
    let mut roots = [0u8; K * N];
    let mut t = 0;
    while t < K {
        let at = N + t * (A + 1) * N;
        let index = ((t as u32) << A as u32) + d.leaves[t];
        let mut adrs = address(p, FORS_TREE, p.leaf, 0, index);
        let leaf = h.f(&adrs, &sig[at..at + N]);
        let root = climb(&h, leaf, index, &sig[at + N..at + (A + 1) * N], A, &mut adrs);
        copy(&mut roots[t * N..(t + 1) * N], &root);
        t += 1;
    }
    let mut signed = h.t(&address(p, FORS_ROOTS, p.leaf, 0, 0), &roots);

    let mut index = d.position;
    let mut layer = 0;
    while layer < LAYERS {
        let p = place(layer, index);
        let at = layer_at(layer);
        let mut counter = 0u32;
        let mut i = 0;
        while i < 4 {
            counter = (counter << 8) | (sig[at + i] as u32);
            i += 1;
        }
        let state = h.digit_state(p, &signed);
        let mut c = 0;
        while smallest && c < counter {
            if digits(&state, c).is_some() {
                return false;
            }
            c += 1;
        }
        let digit = match digits(&state, counter) {
            Some(x) => x,
            None => return false,
        };
        let mut ends = [0u8; CHAINS * N];
        i = 0;
        while i < CHAINS {
            let from = at + 4 + i * N;
            let end = chain(&h, p, i, &sig[from..from + N], digit[i], STEPS);
            copy(&mut ends[i * N..(i + 1) * N], &end);
            i += 1;
        }
        let leaf = h.t(&address(p, WOTS_PK, p.leaf, 0, 0), &ends);
        let path = at + WOTS_LEN;
        let mut adrs = address(p, TREE, 0, 0, 0);
        signed = climb(&h, leaf, p.leaf, &sig[path..path + HEIGHTS[layer] * N], HEIGHTS[layer], &mut adrs);
        index = p.tree;
        layer += 1;
    }
    let mut diff = 0u8;
    let mut i = 0;
    while i < N {
        diff |= signed[i] ^ pk[N + i];
        i += 1;
    }
    diff == 0
}

/// Verifies a signature of `msg` under a context of up to 255 bytes, which
/// may be empty.
pub fn verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    check(pk, msg, ctx, sig, false)
}

/// Whether a signature verifies and each of its counters is the smallest one
/// that qualifies, as a signer must choose them. This is for signers and
/// wallets, before they publish a signature: one that fails may give away a
/// one-time key. It is not a rule of the chain, where `verify` decides.
pub fn is_canonical(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    // The search for smaller counters is only worth it if the rest is right.
    check(pk, msg, ctx, sig, false) && check(pk, msg, ctx, sig, true)
}

/// BLAKE2b-512 of the parameter block P, which every key depends on.
fn parameter_hash() -> [u8; 64] {
    let words: [u32; 16] = [
        N as u32,
        K as u32,
        A as u32,
        0, // grinding bits
        LAYERS as u32,
        HEIGHTS[0] as u32,
        LIVE[0] as u32,
        HEIGHTS[1] as u32,
        LIVE[1] as u32,
        HEIGHTS[2] as u32,
        LIVE[2] as u32,
        3, // bits in a digit
        CHAINS as u32,
        SUM,
        1, // leading bits that have to be zero
        4, // bytes in a counter
    ];
    let mut c = Blake2b::new();
    let mut i = 0;
    while i < 16 {
        c.update(&be32(words[i]));
        i += 1;
    }
    c.update(&be32(16));
    c.update(&MSG);
    c.update(&be32(16));
    c.update(&DGS);
    c.update(&be32(16));
    c.update(&RND);
    c.update(&be32(8));
    c.update(&WOT);
    c.update(&be32(16));
    c.update(&PRN);
    c.update(&be32(11));
    c.update(b"BLAKE2s-256");
    c.finalize()
}

// What signing needs: the secret seed, and the states that are keyed by the
// other secret, SK.prf, and have absorbed the public seed.
#[derive(Clone, Copy)]
struct Signer {
    custody: bool,
    h: Hashes,
    sk_seed: [u8; N],
    randomizer: Blake2b,
    sibling: Blake2b,
}

/// Returns None if an input has the wrong length or the mode is unknown.
fn signer(mode: u8, secret: &[u8], pk_seed: &[u8]) -> Option<Signer> {
    if mode > CUSTODY || secret.len() != SECRET_LEN || pk_seed.len() != N {
        return None;
    }
    let parameters = parameter_hash();
    let mut seeds = [[0u8; N]; 2];
    let mut role = 0;
    while role < 2 {
        let mut c = match Blake2b::with(64, secret, &[], &[]) {
            Some(c) => c,
            None => return None,
        };
        c.update(&[mode, role as u8]);
        c.update(&parameters);
        seeds[role] = node(&c.finalize());
        role += 1;
    }
    let mut randomizer = match Blake2b::with(64, &seeds[1], &[], &RND) {
        Some(c) => c,
        None => return None,
    };
    randomizer.update(pk_seed);
    let mut sibling = match Blake2b::with(64, &seeds[1], &[], &PRN) {
        Some(c) => c,
        None => return None,
    };
    sibling.update(pk_seed);
    Some(Signer {
        custody: mode == CUSTODY,
        h: hashes(pk_seed),
        sk_seed: seeds[0],
        randomizer: randomizer,
        sibling: sibling,
    })
}

/// Hashes the 2^height nodes in `nodes` up to their root, and writes the
/// sibling of node `target` and of each node above it to `path`. `adrs` is the
/// address of the tree's nodes, and `base` the index of the first one among
/// all of height 0. What was in `nodes` is lost.
fn fold(
    h: &Hashes,
    nodes: &mut [u8],
    height: usize,
    base: u32,
    target: u32,
    adrs: &mut [u8; 22],
    path: &mut [u8],
) -> [u8; N] {
    let mut j = 0;
    while j < height {
        let sibling = ((target >> j as u32) ^ 1) as usize;
        copy(&mut path[j * N..(j + 1) * N], &nodes[sibling * N..(sibling + 1) * N]);
        set_height(adrs, (j + 1) as u32);
        let count = 1usize << (height - j - 1) as u32;
        let mut i = 0;
        while i < count {
            set_index(adrs, (base >> (j + 1) as u32) + i as u32);
            let parent = h.h(adrs, &nodes[2 * i * N..(2 * i + 1) * N], &nodes[(2 * i + 1) * N..(2 * i + 2) * N]);
            copy(&mut nodes[i * N..(i + 1) * N], &parent);
            i += 1;
        }
        j += 1;
    }
    node(&nodes[0..N])
}

impl Signer {
    /// The height of the part of a tree that this key builds.
    fn live(&self, layer: usize) -> usize {
        if self.custody {
            HEIGHTS[layer]
        } else {
            LIVE[layer]
        }
    }

    fn wots_secret(&self, p: Place, i: usize) -> [u8; N] {
        self.h.f(&address(p, WOTS_PRF, p.leaf, i as u32, 0), &self.sk_seed)
    }

    fn fors_secret(&self, p: Place, index: u32) -> [u8; N] {
        self.h.f(&address(p, FORS_PRF, p.leaf, 0, index), &self.sk_seed)
    }

    fn wots_pk(&self, p: Place) -> [u8; N] {
        let mut ends = [0u8; CHAINS * N];
        let mut i = 0;
        while i < CHAINS {
            let end = chain(&self.h, p, i, &self.wots_secret(p, i), 0, STEPS);
            copy(&mut ends[i * N..(i + 1) * N], &end);
            i += 1;
        }
        self.h.t(&address(p, WOTS_PK, p.leaf, 0, 0), &ends)
    }

    /// The leaves of a tree that this key builds.
    fn leaves(&self, layer: usize, tree: u32) -> Vec<u8> {
        let count = 1usize << self.live(layer) as u32;
        let mut out = vec![0u8; count * N];
        let mut i = 0;
        while i < count {
            let pk = self.wots_pk(Place { layer: layer, tree: tree, leaf: i as u32 });
            copy(&mut out[i * N..(i + 1) * N], &pk);
            i += 1;
        }
        out
    }

    /// The root of the tree that `p` is in, and the path of `p` in it, from
    /// the leaves that this key builds.
    fn tree(&self, p: Place, mut leaves: Vec<u8>, path: &mut [u8]) -> [u8; N] {
        let live = self.live(p.layer);
        let mut adrs = address(p, TREE, 0, 0, 0);
        let mut root = fold(&self.h, &mut leaves, live, 0, p.leaf, &mut adrs, path);
        // The right half of each level above is made up, not built.
        let mut j = live;
        while j < HEIGHTS[p.layer] {
            let mut c = self.sibling;
            c.update(&address(p, TREE, 0, j as u32, 1));
            let right = node(&c.finalize());
            copy(&mut path[j * N..(j + 1) * N], &right);
            root = self.h.h(&address(p, TREE, 0, (j + 1) as u32, 0), &root, &right);
            j += 1;
        }
        root
    }

    /// Finds the randomizer, and the digest that it leads to. Returns None if
    /// no counter gives a position that this key can sign at.
    ///
    /// How long a regular key looks depends on SK.prf: about 512 tries, as the
    /// format needs. It tells nothing about SK.prf unless BLAKE2b is broken.
    fn randomize(&self, pk: &[u8], msg: &[u8], ctx: &[u8]) -> Option<([u8; N], Digest)> {
        let mut state = self.randomizer;
        absorb(&mut state, msg, ctx);
        let mut counter = 0u32;
        loop {
            let mut c = state;
            c.update(&be32(counter));
            let r = node(&c.finalize());
            let d = digest(pk, msg, ctx, &r);
            if self.custody || d.position & PRUNED == 0 {
                return Some((r, d));
            }
            if counter == 0xffffffff {
                return None;
            }
            counter += 1;
        }
    }

    /// Writes the FORS signature to `out` and returns the FORS public key.
    fn fors_sign(&self, d: &Digest, out: &mut [u8]) -> [u8; N] {
        let p = place(0, d.position);
        let mut roots = [0u8; K * N];
        let mut nodes = vec![0u8; N << A as u32];
        let mut t = 0;
        while t < K {
            let at = t * (A + 1) * N;
            let base = (t as u32) << A as u32;
            let mut adrs = address(p, FORS_TREE, p.leaf, 0, 0);
            let mut i = 0;
            while i < 1usize << A as u32 {
                set_height(&mut adrs, 0);
                set_index(&mut adrs, base + i as u32);
                let leaf = self.h.f(&adrs, &self.fors_secret(p, base + i as u32));
                copy(&mut nodes[i * N..(i + 1) * N], &leaf);
                i += 1;
            }
            copy(&mut out[at..at + N], &self.fors_secret(p, base + d.leaves[t]));
            let path = &mut out[at + N..at + (A + 1) * N];
            let root = fold(&self.h, &mut nodes, A, base, d.leaves[t], &mut adrs, path);
            copy(&mut roots[t * N..(t + 1) * N], &root);
            t += 1;
        }
        self.h.t(&address(p, FORS_ROOTS, p.leaf, 0, 0), &roots)
    }

    /// Writes the counter and the chain values of a one-time signature to
    /// `out`. Returns false if no counter qualifies.
    ///
    /// It has to be the smallest counter that does: a key that gives away the
    /// chain values of two can be forged. What it signs is public, so the
    /// time that this takes is no secret.
    fn wots_sign(&self, p: Place, signed: &[u8; N], out: &mut [u8]) -> bool {
        let state = self.h.digit_state(p, signed);
        let mut counter = 0u32;
        loop {
            match digits(&state, counter) {
                Some(d) => {
                    copy(&mut out[0..4], &be32(counter));
                    let mut i = 0;
                    while i < CHAINS {
                        let v = chain(&self.h, p, i, &self.wots_secret(p, i), 0, d[i]);
                        copy(&mut out[4 + i * N..4 + (i + 1) * N], &v);
                        i += 1;
                    }
                    return true;
                }
                None => {}
            }
            if counter == 0xffffffff {
                return false;
            }
            counter += 1;
        }
    }
}

/// Makes a key pair from a mode, REGULAR or CUSTODY, a 40-byte secret and a
/// 20-byte public seed. Returns (public key, secret key), or None if an input
/// has the wrong length or the mode is unknown.
///
/// The secret has to be random and used for nothing else. The public seed has
/// to be random too, or derived from a secret, and no other key may have it.
pub fn keygen(mode: u8, secret: &[u8], pk_seed: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let s = match signer(mode, secret, pk_seed) {
        Some(s) => s,
        None => return None,
    };
    let mut path = [0u8; 16 * N];
    let top = LAYERS - 1;
    let root = s.tree(Place { layer: top, tree: 0, leaf: 0 }, s.leaves(top, 0), &mut path);
    let mut pk = vec![0u8; PK_LEN];
    copy(&mut pk[0..N], pk_seed);
    copy(&mut pk[N..2 * N], &root);
    let mut sk = vec![0u8; SK_LEN];
    sk[0] = mode;
    copy(&mut sk[1..1 + SECRET_LEN], secret);
    copy(&mut sk[1 + SECRET_LEN..SK_LEN], &pk);
    Some((pk, sk))
}

fn load(sk: &[u8]) -> Option<Signer> {
    if sk.len() != SK_LEN {
        return None;
    }
    signer(sk[0], &sk[1..1 + SECRET_LEN], &sk[1 + SECRET_LEN..1 + SECRET_LEN + N])
}

/// The leaves of the top tree that a key builds, for `sign_with_leaves`: 10,240
/// bytes for a regular key and 1,310,720 for a custody key. They are not
/// secret. Returns None if the key is malformed.
pub fn top_leaves(sk: &[u8]) -> Option<Vec<u8>> {
    match load(sk) {
        Some(s) => Some(s.leaves(LAYERS - 1, 0)),
        None => None,
    }
}

/// Signs `msg` under a context of up to 255 bytes, which may be empty. The same
/// inputs always give the same signature.
///
/// Returns None if the context is too long, the key is malformed, or its parts
/// don't belong together.
///
/// This builds the leaves of the top tree again each time, which is most of
/// the work, and for a custody key nearly all of it. Keep them and call
/// `sign_with_leaves` to sign more than once.
pub fn sign(sk: &[u8], msg: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
    match top_leaves(sk) {
        Some(leaves) => sign_with_leaves(sk, &leaves, msg, ctx),
        None => None,
    }
}

/// Signs like `sign`, with the result of `top_leaves` for the same key. Returns
/// None also if the leaves are of another key.
pub fn sign_with_leaves(sk: &[u8], leaves: &[u8], msg: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
    let s = match load(sk) {
        Some(s) => s,
        None => return None,
    };
    let top = LAYERS - 1;
    if ctx.len() > 255 || leaves.len() != N << s.live(top) as u32 {
        return None;
    }
    let pk = &sk[1 + SECRET_LEN..SK_LEN];
    let (r, d) = match s.randomize(pk, msg, ctx) {
        Some(x) => x,
        None => return None,
    };
    let mut sig = vec![0u8; SIG_LEN];
    copy(&mut sig[0..N], &r);

    // The top tree comes first, so that nothing is signed if it is not the
    // one of this key.
    let p = Place { layer: top, tree: 0, leaf: d.position >> (HEIGHTS[0] + HEIGHTS[1]) as u32 };
    let root = s.tree(p, leaves.to_vec(), &mut sig[layer_at(top) + WOTS_LEN..SIG_LEN]);
    let mut i = 0;
    while i < N {
        if root[i] != pk[N + i] {
            return None;
        }
        i += 1;
    }

    let mut signed = s.fors_sign(&d, &mut sig[N..N + FORS_LEN]);
    let mut index = d.position;
    let mut layer = 0;
    while layer < LAYERS {
        let p = place(layer, index);
        let at = layer_at(layer);
        if !s.wots_sign(p, &signed, &mut sig[at..at + WOTS_LEN]) {
            return None;
        }
        if layer < top {
            let path = at + WOTS_LEN;
            signed = s.tree(p, s.leaves(layer, p.tree), &mut sig[path..path + HEIGHTS[layer] * N]);
        }
        index = p.tree;
        layer += 1;
    }
    Some(sig)
}
