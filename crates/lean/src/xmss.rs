// leanXMSS: one Merkle tree of height 32 over WOTS+C keys, with Keccak-256.
//
// It is stateful: each leaf signs one message, ever. In Ethereum the leaf is
// the slot. A key covers a range of leaves, and values from the seed stand
// for the subtrees outside it. Making it takes time and memory in
// proportion to the range.
//
// The first randomizer comes from the secret key, and the signer counts up from
// there. So the time to sign can tell which one was first. That says nothing
// about the key unless Keccak-256 is broken.

use crate::*;

const HEIGHT: usize = 32;
/// WOTS+C: 80 chains of 4 positions, with digits of sum 160.
const V: usize = 80;
const LAST: u32 = 3;
const SUM: u32 = 160;

pub const SIGNATURE_LEN: usize = 4 + N + V * N + HEIGHT * N;
/// The most leaves that keygen takes. The format allows 2^32, but such a key
/// would need 160 GB here.
pub const MAX_LEAVES: u32 = 1 << 24;

/// FIPS 205's framing of a message under the context leanXMSS:160-v1.
const FRAME: [u8; 20] = *b"\x00\x12leanXMSS:160-v1\x00\x00\x00";

/// A secret key for the leaves `first` to `last`, with its part of the tree.
/// It does not know which leaves it has used.
pub struct Key {
    seed: [u8; SEED_LEN],
    p: Node,
    prf: [u8; 32],
    root: Node,
    first: u32,
    last: u32,
    /// At each height, the nodes with a leaf of the range below them.
    nodes: Vec<u8>,
    /// Where in `nodes` each height starts.
    starts: [usize; HEIGHT + 1],
}

/// The digits that leaf `e` signs, or None unless their sum is right.
fn digits(p: &Node, root: &Node, e: u32, msg: &[u8], r: &Node) -> Option<[u32; V]> {
    let d = keccak(&[r, p, root, &FRAME, msg, &be32(e)]);
    let mut out = [0u32; V];
    let mut sum = 0;
    let mut i = 0;
    while i < V {
        out[i] = (d[i / 4] >> (6 - 2 * (i % 4)) as u32) as u32 & 3;
        sum += out[i];
        i += 1;
    }
    if sum == SUM {
        Some(out)
    } else {
        None
    }
}

fn wots_pk(p: &Node, seed: &[u8], e: u32) -> Node {
    let mut ends = secrets(p, seed, &addr(0, 0, WOTS_PRF, e, 0, 0), V);
    let mut i = 0;
    while i < V {
        let end = chain(p, 0, 0, e, i, node_at(&ends, i * N), 0, LAST);
        put(&mut ends, i * N, &end);
        i += 1;
    }
    th(p, &addr(0, 0, WOTS_PK, e, 0, 0), &ends)
}

/// Node `j` at height `z`, from the kept ones or from the seed.
fn node(p: &Node, seed: &[u8], first: u32, last: u32, nodes: &[u8], starts: &[usize; HEIGHT + 1], z: usize, j: u32) -> Node {
    let low = first >> z as u32;
    if j >= low && j <= last >> z as u32 {
        node_at(nodes, starts[z] + (j - low) as usize * N)
    } else {
        node_at(&secrets(p, seed, &addr(0, 0, SURROGATE, 0, z as u32, j), 1), 0)
    }
}

/// The key of a 32-byte secret seed for the leaves `first` to `last`, at most
/// 2^24 of them. One seed is for one key: never use it with two ranges.
pub fn keygen(seed: &[u8], first: u32, last: u32) -> Option<Key> {
    if seed.len() != SEED_LEN || first > last || last - first >= MAX_LEAVES {
        return None;
    }
    let mut own = [0u8; SEED_LEN];
    let mut i = 0;
    while i < SEED_LEN {
        own[i] = seed[i];
        i += 1;
    }
    let mut sp = Sponge::shake256();
    sp.absorb(b"leanXMSS\x00\x00\x00\x00");
    sp.absorb(&be32(first));
    sp.absorb(&be32(last));
    sp.absorb(&addr(0, 0, KEYS, 0, 0, 0));
    sp.absorb(seed);
    let mut p = [0u8; N];
    sp.squeeze(&mut p);
    let mut prf = [0u8; 32];
    sp.squeeze(&mut prf);

    let mut nodes = Vec::new();
    let mut starts = [0usize; HEIGHT + 1];
    let mut k = 0;
    while k <= last - first {
        push_all(&mut nodes, &wots_pk(&p, seed, first + k));
        k += 1;
    }
    let mut z = 1;
    while z < HEIGHT {
        starts[z] = nodes.len();
        let low = first >> z as u32;
        let high = last >> z as u32;
        k = 0;
        while k <= high - low {
            let j = low + k;
            let l = node(&p, seed, first, last, &nodes, &starts, z - 1, 2 * j);
            let r = node(&p, seed, first, last, &nodes, &starts, z - 1, 2 * j + 1);
            push_all(&mut nodes, &parent(&p, &addr(0, 0, TREE, 0, z as u32, j), &l, &r));
            k += 1;
        }
        z += 1;
    }
    starts[HEIGHT] = nodes.len();
    let l = node(&p, seed, first, last, &nodes, &starts, HEIGHT - 1, 0);
    let r = node(&p, seed, first, last, &nodes, &starts, HEIGHT - 1, 1);
    let root = parent(&p, &addr(0, 0, TREE, 0, HEIGHT as u32, 0), &l, &r);
    Some(Key { seed: own, p: p, prf: prf, root: root, first: first, last: last, nodes: nodes, starts: starts })
}

pub fn public_key(key: &Key) -> Vec<u8> {
    let mut out = Vec::new();
    push_all(&mut out, &key.p);
    push_all(&mut out, &key.root);
    out
}

/// Signs a message of 40 bytes with leaf `e`. The caller must never use a
/// leaf for two messages. None for another length, a leaf outside the key's
/// range, or if the search runs out, which takes 2^32 failures.
pub fn sign(key: &Key, e: u32, msg: &[u8]) -> Option<Vec<u8>> {
    if msg.len() != MESSAGE_LEN || e < key.first || e > key.last {
        return None;
    }
    let p = &key.p;
    let mut r = truncate(&keccak(&[&key.prf, p, &FRAME, msg, &be32(e)]));
    let mut tries = 0u32;
    let x = loop {
        match digits(p, &key.root, e, msg, &r) {
            Some(x) => break x,
            None => {
                if tries == u32::MAX {
                    return None;
                }
                tries += 1;
                next_randomizer(&mut r);
            }
        }
    };
    let mut out = Vec::new();
    push_all(&mut out, &be32(e));
    push_all(&mut out, &r);
    let begin = secrets(p, &key.seed, &addr(0, 0, WOTS_PRF, e, 0, 0), V);
    let mut i = 0;
    while i < V {
        push_all(&mut out, &chain(p, 0, 0, e, i, node_at(&begin, i * N), 0, x[i]));
        i += 1;
    }
    let mut z = 0;
    while z < HEIGHT {
        let j = (e >> z as u32) ^ 1;
        push_all(&mut out, &node(p, &key.seed, key.first, key.last, &key.nodes, &key.starts, z, j));
        z += 1;
    }
    Some(out)
}

/// The leaf that a signature names, which a verifier should compare with the
/// one that it expects. None if it is too short.
pub fn leaf_of(sig: &[u8]) -> Option<u32> {
    if sig.len() < 4 {
        return None;
    }
    Some((sig[0] as u32) << 24 | (sig[1] as u32) << 16 | (sig[2] as u32) << 8 | sig[3] as u32)
}

pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() != PUBLIC_KEY_LEN || msg.len() != MESSAGE_LEN || sig.len() != SIGNATURE_LEN {
        return false;
    }
    let p = node_at(pk, 0);
    let root = node_at(pk, N);
    let e = match leaf_of(sig) {
        Some(e) => e,
        None => return false,
    };
    let x = match digits(&p, &root, e, msg, &node_at(sig, 4)) {
        Some(x) => x,
        None => return false,
    };
    let mut ends = [0u8; V * N];
    let mut i = 0;
    while i < V {
        let end = chain(&p, 0, 0, e, i, node_at(sig, 4 + N + i * N), x[i], LAST);
        put(&mut ends, i * N, &end);
        i += 1;
    }
    let mut m = th(&p, &addr(0, 0, WOTS_PK, e, 0, 0), &ends);
    let mut at = 4 + N + V * N;
    let mut z = 1;
    while z <= HEIGHT {
        // The root is node 0 at height 32, and a shift by 32 would overflow.
        let j = (e >> (z - 1) as u32) >> 1;
        m = join(&p, &addr(0, 0, TREE, 0, z as u32, j), e >> (z - 1) as u32, &m, &sig[at..at + N]);
        at += N;
        z += 1;
    }
    same(&m, &root)
}
