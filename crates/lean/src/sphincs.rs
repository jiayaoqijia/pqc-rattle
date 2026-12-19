// leanSPHINCS: SLH-DSA (FIPS 205) with Keccak-256, WOTS+C as its one-time
// signature, and three layers of trees of heights 5, 5 and 20.
//
// A signer keeps only the first 2^kept leaves of the top tree, and draws
// randomizers until the message falls on one of them. The other subtrees
// are replaced by values from the seed, which every signature publishes.
//
// The first randomizer comes from the secret key, and the signer counts up from
// there. So the time to sign can tell which one was first. That says nothing
// about the key unless Keccak-256 is broken. The other searches depend only on
// what the signature shows.

use crate::*;

const LAYERS: usize = 3;
const HEIGHTS: [usize; LAYERS] = [5, 5, 20];
const TOP: usize = 20;
/// FORS: 17 trees of height 10.
const K: usize = 17;
const A: usize = 10;
/// WOTS+C: 40 chains of 16 positions, with digits of sum 375.
const V: usize = 40;
const LAST: u32 = 15;
const SUM: u32 = 375;

const FORS_TREE: u8 = 3;
const FORS_ROOTS: u8 = 4;
const FORS_PRF: u8 = 6;
const ENCODING: u8 = 7;

/// The two sizes that the specification allows for the kept part of the top
/// tree. A standard key is for up to 130,687 signatures, and an automated
/// one for up to 33,981,680. Making an automated key takes a thousand times
/// as long.
pub const STANDARD: usize = 10;
pub const AUTOMATED: usize = 20;

pub const SIGNATURE_LEN: usize = N + K * (A + 1) * N + LAYERS * (4 + V * N) + (5 + 5 + 20) * N;

/// FIPS 205's framing of a message under the context leanSPHINCS:160-v1.
const FRAME: [u8; 20] = *b"\x00\x12leanSPHINCS:160-v1";

/// A secret key, with the part of the top tree that it keeps.
pub struct Key {
    seed: [u8; SEED_LEN],
    p: Node,
    prf: [u8; 32],
    root: Node,
    kept: usize,
    /// The kept nodes: 2^kept leaves, then each level above them.
    nodes: Vec<u8>,
    /// What stands for the rest of the top tree, from height `kept` up.
    surrogates: Vec<u8>,
}

/// The digits that a one-time key signs, or None unless their sum is right.
fn digits(p: &Node, layer: usize, tree: u64, leaf: u32, m: &Node, counter: &[u8]) -> Option<[u32; V]> {
    let h = keccak(&[p, &addr(layer, tree, ENCODING, leaf, 0, 0), m, counter]);
    let mut out = [0u32; V];
    let mut sum = 0;
    let mut i = 0;
    while i < V {
        let b = h[i / 2] as u32;
        out[i] = if i % 2 == 0 { b >> 4 } else { b & 15 };
        sum += out[i];
        i += 1;
    }
    if sum == SUM {
        Some(out)
    } else {
        None
    }
}

fn wots_pk(p: &Node, seed: &[u8], layer: usize, tree: u64, leaf: u32) -> Node {
    let mut ends = secrets(p, seed, &addr(layer, tree, WOTS_PRF, leaf, 0, 0), V);
    let mut i = 0;
    while i < V {
        let end = chain(p, layer, tree, leaf, i, node_at(&ends, i * N), 0, LAST);
        put(&mut ends, i * N, &end);
        i += 1;
    }
    th(p, &addr(layer, tree, WOTS_PK, leaf, 0, 0), &ends)
}

/// Appends the counter and the opened chains.
fn wots_sign(out: &mut Vec<u8>, p: &Node, seed: &[u8], layer: usize, tree: u64, leaf: u32, m: &Node) -> Option<()> {
    let mut counter = 0u32;
    let x = loop {
        match digits(p, layer, tree, leaf, m, &be32(counter)) {
            Some(x) => break x,
            None => {
                if counter == u32::MAX {
                    return None;
                }
                counter += 1;
            }
        }
    };
    push_all(out, &be32(counter));
    let starts = secrets(p, seed, &addr(layer, tree, WOTS_PRF, leaf, 0, 0), V);
    let mut i = 0;
    while i < V {
        push_all(out, &chain(p, layer, tree, leaf, i, node_at(&starts, i * N), 0, x[i]));
        i += 1;
    }
    Some(())
}

/// The one-time public key that a signature leads to. `sig` is the counter
/// and the chains.
fn wots_from_sig(p: &Node, layer: usize, tree: u64, leaf: u32, m: &Node, sig: &[u8]) -> Option<Node> {
    let x = match digits(p, layer, tree, leaf, m, &sig[0..4]) {
        Some(x) => x,
        None => return None,
    };
    let mut ends = [0u8; V * N];
    let mut i = 0;
    while i < V {
        let end = chain(p, layer, tree, leaf, i, node_at(sig, 4 + i * N), x[i], LAST);
        put(&mut ends, i * N, &end);
        i += 1;
    }
    Some(th(p, &addr(layer, tree, WOTS_PK, leaf, 0, 0), &ends))
}

/// Puts the levels of a tree after its 2^height leaves. The nodes of a level
/// are numbered from `first` at the leaves.
fn grow(p: &Node, nodes: &mut Vec<u8>, height: usize, layer: usize, tree: u64, kind: u8, leaf: u32, first: u32) {
    let mut from = 0;
    let mut z = 1;
    while z <= height {
        let count = 1usize << (height - z) as u32;
        let mut i = 0;
        while i < count {
            let a = addr(layer, tree, kind, leaf, z as u32, (first >> z as u32) + i as u32);
            let l = node_at(nodes, from + 2 * i * N);
            let r = node_at(nodes, from + (2 * i + 1) * N);
            push_all(nodes, &parent(p, &a, &l, &r));
            i += 1;
        }
        from += 2 * count * N;
        z += 1;
    }
}

/// Appends the siblings on the way from leaf `index` up `height` levels.
fn push_path(out: &mut Vec<u8>, nodes: &[u8], height: usize, index: usize) {
    let mut from = 0;
    let mut z = 0;
    while z < height {
        push_all(out, &node_at(nodes, from + ((index >> z as u32) ^ 1) * N));
        from += (1usize << (height - z) as u32) * N;
        z += 1;
    }
}

/// The tree and the leaf of a hypertree index at a layer.
fn position(index: u32, layer: usize) -> (u64, u32) {
    let e = if layer == 0 { index } else if layer == 1 { index >> 5 } else { index >> 10 };
    let h = HEIGHTS[layer] as u32;
    ((e >> h) as u64, e & ((1 << h) - 1))
}

/// Which leaf of the hypertree signs, and which secret each FORS tree opens.
fn digest(r: &Node, p: &Node, root: &Node, msg: &[u8]) -> (u32, [u32; K]) {
    let d = keccak(&[r, p, root, &FRAME, msg]);
    let mut picks = [0u32; K];
    let mut c = 0;
    while c < K {
        let mut x = 0u32;
        let mut b = c * A;
        while b < (c + 1) * A {
            x = (x << 1) | ((d[b / 8] >> (7 - b % 8) as u32) & 1) as u32;
            b += 1;
        }
        picks[c] = x;
        c += 1;
    }
    let tree = ((d[22] as u32) << 24 | (d[23] as u32) << 16 | (d[24] as u32) << 8 | d[25] as u32) & 0x1ffffff;
    (tree << 5 | (d[26] & 31) as u32, picks)
}

/// Appends the FORS signature and gives the FORS public key.
fn fors_sign(out: &mut Vec<u8>, p: &Node, seed: &[u8], tree: u64, leaf: u32, picks: &[u32; K]) -> Node {
    let mut roots = Vec::new();
    let mut c = 0;
    while c < K {
        let first = (c << A as u32) as u32;
        let sk = secrets(p, seed, &addr(0, tree, FORS_PRF, leaf, 0, first), 1 << A as u32);
        let mut nodes = Vec::new();
        let mut j = 0;
        while j < 1 << A as u32 {
            let a = addr(0, tree, FORS_TREE, leaf, 0, first + j as u32);
            push_all(&mut nodes, &th(p, &a, &node_at(&sk, j * N)));
            j += 1;
        }
        grow(p, &mut nodes, A, 0, tree, FORS_TREE, leaf, first);
        push_all(&mut roots, &node_at(&nodes, nodes.len() - N));
        let pick = picks[c] as usize;
        push_all(out, &node_at(&sk, pick * N));
        push_path(out, &nodes, A, pick);
        c += 1;
    }
    th(p, &addr(0, tree, FORS_ROOTS, leaf, 0, 0), &roots)
}

fn fors_from_sig(p: &Node, tree: u64, leaf: u32, picks: &[u32; K], sig: &[u8]) -> Node {
    let mut roots = [0u8; K * N];
    let mut c = 0;
    while c < K {
        let at = c * (A + 1) * N;
        let index = (c << A as u32) as u32 + picks[c];
        let mut node = th(p, &addr(0, tree, FORS_TREE, leaf, 0, index), &sig[at..at + N]);
        let mut z = 1;
        while z <= A {
            let a = addr(0, tree, FORS_TREE, leaf, z as u32, index >> z as u32);
            node = join(p, &a, index >> (z - 1) as u32, &node, &sig[at + z * N..at + (z + 1) * N]);
            z += 1;
        }
        put(&mut roots, c * N, &node);
        c += 1;
    }
    th(p, &addr(0, tree, FORS_ROOTS, leaf, 0, 0), &roots)
}

/// The key of a 32-byte secret seed. `kept` is STANDARD or AUTOMATED, and is
/// part of the key: the same seed gives other keys for the two.
pub fn keygen(seed: &[u8], kept: usize) -> Option<Key> {
    if seed.len() != SEED_LEN || (kept != STANDARD && kept != AUTOMATED) {
        return None;
    }
    let mut prefix = [0u8; N];
    let tag = *b"leanSPHINCS";
    let mut i = 0;
    while i < tag.len() {
        prefix[i] = tag[i];
        i += 1;
    }
    prefix[N - 1] = kept as u8;
    let mut sp = Sponge::shake256();
    sp.absorb(&prefix);
    sp.absorb(&addr(0, 0, KEYS, 0, 0, 0));
    sp.absorb(seed);
    let mut p = [0u8; N];
    sp.squeeze(&mut p);
    let mut prf = [0u8; 32];
    sp.squeeze(&mut prf);
    let mut own = [0u8; SEED_LEN];
    i = 0;
    while i < SEED_LEN {
        own[i] = seed[i];
        i += 1;
    }

    let mut nodes = Vec::new();
    let mut j = 0;
    while j < 1u32 << kept as u32 {
        push_all(&mut nodes, &wots_pk(&p, seed, 2, 0, j));
        j += 1;
    }
    grow(&p, &mut nodes, kept, 2, 0, TREE, 0, 0);
    let surrogates = secrets(&p, seed, &addr(2, 0, SURROGATE, 0, 0, 0), TOP - kept);
    let mut root = node_at(&nodes, nodes.len() - N);
    let mut z = kept + 1;
    while z <= TOP {
        let right = node_at(&surrogates, (z - kept - 1) * N);
        root = parent(&p, &addr(2, 0, TREE, 0, z as u32, 0), &root, &right);
        z += 1;
    }
    Some(Key { seed: own, p: p, prf: prf, root: root, kept: kept, nodes: nodes, surrogates: surrogates })
}

pub fn public_key(key: &Key) -> Vec<u8> {
    let mut out = Vec::new();
    push_all(&mut out, &key.p);
    push_all(&mut out, &key.root);
    out
}

/// Signs a message of 40 bytes. The same message always gets the same
/// signature. None for another length, or if a search runs out, which takes
/// 2^32 failures.
pub fn sign(key: &Key, msg: &[u8]) -> Option<Vec<u8>> {
    if msg.len() != MESSAGE_LEN {
        return None;
    }
    let p = &key.p;
    let mut r = truncate(&keccak(&[&key.prf, p, &FRAME, msg]));
    let mut tries = 0u32;
    let (index, picks) = loop {
        let (index, picks) = digest(&r, p, &key.root, msg);
        if ((index >> 10) as usize) < 1usize << key.kept as u32 {
            break (index, picks);
        }
        if tries == u32::MAX {
            return None;
        }
        tries += 1;
        next_randomizer(&mut r);
    };
    let mut out = Vec::new();
    push_all(&mut out, &r);
    let (tree, leaf) = position(index, 0);
    let mut m = fors_sign(&mut out, p, &key.seed, tree, leaf, &picks);
    let mut layer = 0;
    while layer < LAYERS {
        let (tree, leaf) = position(index, layer);
        match wots_sign(&mut out, p, &key.seed, layer, tree, leaf, &m) {
            Some(()) => {}
            None => return None,
        }
        if layer < 2 {
            let mut nodes = Vec::new();
            let mut j = 0;
            while j < 1u32 << HEIGHTS[layer] as u32 {
                push_all(&mut nodes, &wots_pk(p, &key.seed, layer, tree, j));
                j += 1;
            }
            grow(p, &mut nodes, HEIGHTS[layer], layer, tree, TREE, 0, 0);
            push_path(&mut out, &nodes, HEIGHTS[layer], leaf as usize);
            m = node_at(&nodes, nodes.len() - N);
        } else {
            push_path(&mut out, &key.nodes, key.kept, leaf as usize);
            push_all(&mut out, &key.surrogates);
        }
        layer += 1;
    }
    Some(out)
}

pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() != PUBLIC_KEY_LEN || msg.len() != MESSAGE_LEN || sig.len() != SIGNATURE_LEN {
        return false;
    }
    let p = node_at(pk, 0);
    let root = node_at(pk, N);
    let (index, picks) = digest(&node_at(sig, 0), &p, &root, msg);
    let (tree, leaf) = position(index, 0);
    let mut at = N + K * (A + 1) * N;
    let mut m = fors_from_sig(&p, tree, leaf, &picks, &sig[N..at]);
    let mut layer = 0;
    while layer < LAYERS {
        let (tree, leaf) = position(index, layer);
        m = match wots_from_sig(&p, layer, tree, leaf, &m, &sig[at..at + 4 + V * N]) {
            Some(x) => x,
            None => return false,
        };
        at += 4 + V * N;
        let mut z = 1;
        while z <= HEIGHTS[layer] {
            let a = addr(layer, tree, TREE, 0, z as u32, leaf >> z as u32);
            m = join(&p, &a, leaf >> (z - 1) as u32, &m, &sig[at..at + N]);
            at += N;
            z += 1;
        }
        layer += 1;
    }
    same(&m, &root)
}
