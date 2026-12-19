// leanSPHINCS and leanXMSS, the hash-based signatures planned for Ethereum:
// leanSPHINCS is stateless, for accounts (sphincs.rs), and leanXMSS is
// stateful, for validators (xmss.rs).
//
// Written from the Python references and the Lean specifications in
// https://github.com/ethereum/lean-sphincs (commit 8cc0d76) and
// https://github.com/ethereum/lean-xmss (commit 3b90ffe), both MIT or
// Apache-2.0. Both call themselves under audit and may still change. These
// are the versions with hashes of 20 bytes.
//
// Plain loops and fixed-size arrays only, so the files build with both
// rustc and the Rattle Rust dialect.

pub mod sphincs;
pub mod xmss;

use sha3::Sponge;

/// Bytes of a hash value.
pub const N: usize = 20;
/// Bytes of a message, which is usually a hash with its context.
pub const MESSAGE_LEN: usize = 40;
pub const SEED_LEN: usize = 32;
pub const PUBLIC_KEY_LEN: usize = 2 * N;

type Node = [u8; N];

const ADDR_LEN: usize = 22;
type Addr = [u8; ADDR_LEN];

// Address types; 0 to 6 are those of FIPS 205.
const CHAIN: u8 = 0;
const WOTS_PK: u8 = 1;
const TREE: u8 = 2;
const WOTS_PRF: u8 = 5;
const SURROGATE: u8 = 8;
const KEYS: u8 = 9;

/// Where a hash is used: the compressed address of FIPS 205, section 11.2.
fn addr(layer: usize, tree: u64, kind: u8, keypair: u32, a: u32, b: u32) -> Addr {
    let mut out = [0u8; ADDR_LEN];
    out[0] = layer as u8;
    let mut i = 0;
    while i < 8 {
        out[1 + i] = (tree >> (56 - 8 * i) as u32) as u8;
        i += 1;
    }
    out[9] = kind;
    i = 0;
    while i < 4 {
        let shift = (24 - 8 * i) as u32;
        out[10 + i] = (keypair >> shift) as u8;
        out[14 + i] = (a >> shift) as u8;
        out[18 + i] = (b >> shift) as u8;
        i += 1;
    }
    out
}

/// Keccak-256 of the parts, one after another.
fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut sp = Sponge::keccak_256();
    let mut i = 0;
    while i < parts.len() {
        sp.absorb(parts[i]);
        i += 1;
    }
    let mut out = [0u8; 32];
    sp.squeeze(&mut out);
    out
}

fn truncate(h: &[u8; 32]) -> Node {
    node_at(h, 0)
}

fn node_at(x: &[u8], at: usize) -> Node {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = x[at + i];
        i += 1;
    }
    out
}

fn put(out: &mut [u8], at: usize, x: &Node) {
    let mut i = 0;
    while i < N {
        out[at + i] = x[i];
        i += 1;
    }
}

fn push_all(out: &mut Vec<u8>, x: &[u8]) {
    let mut i = 0;
    while i < x.len() {
        out.push(x[i]);
        i += 1;
    }
}

fn be32(x: u32) -> [u8; 4] {
    [(x >> 24) as u8, (x >> 16) as u8, (x >> 8) as u8, x as u8]
}

fn same(a: &Node, b: &[u8]) -> bool {
    let mut d = 0u8;
    let mut i = 0;
    while i < N {
        d |= a[i] ^ b[i];
        i += 1;
    }
    d == 0
}

/// The tweakable hash: the first 20 bytes of Keccak-256(P || address || x).
fn th(p: &Node, a: &Addr, x: &[u8]) -> Node {
    truncate(&keccak(&[p, a, x]))
}

/// `count` secrets of 20 bytes from one call of SHAKE256.
fn secrets(p: &Node, seed: &[u8], a: &Addr, count: usize) -> Vec<u8> {
    let mut sp = Sponge::shake256();
    sp.absorb(p);
    sp.absorb(a);
    sp.absorb(seed);
    let mut out = vec![0u8; count * N];
    sp.squeeze(&mut out);
    out
}

/// The hash of two children.
fn parent(p: &Node, a: &Addr, left: &[u8], right: &[u8]) -> Node {
    truncate(&keccak(&[p, a, left, right]))
}

/// The parent of `node` at `index` and its sibling.
fn join(p: &Node, a: &Addr, index: u32, node: &Node, sibling: &[u8]) -> Node {
    if index & 1 == 0 {
        parent(p, a, node, sibling)
    } else {
        parent(p, a, sibling, node)
    }
}

/// Walks a WOTS+C chain from position `start` to `end`.
fn chain(p: &Node, layer: usize, tree: u64, leaf: u32, i: usize, value: Node, start: u32, end: u32) -> Node {
    let mut x = value;
    let mut j = start;
    while j < end {
        x = th(p, &addr(layer, tree, CHAIN, leaf, i as u32, j), &x);
        j += 1;
    }
    x
}

/// Adds 1 to a big-endian number of 20 bytes, which may wrap.
fn next_randomizer(r: &mut Node) {
    let mut carry = 1u32;
    let mut i = N;
    while i > 0 {
        i -= 1;
        let x = r[i] as u32 + carry;
        r[i] = x as u8;
        carry = x >> 8;
    }
}
