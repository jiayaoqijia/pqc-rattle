// XMSS and XMSS^MT (RFC 8391), with the SP 800-208 parameter sets.
//
// Ported from RFC 8391 and the xmss-reference implementation (CC0), whose
// key formats and pseudorandom key generation this follows:
//
//   pk = OID || root || PUB_SEED
//   sk = OID || index || SK_SEED || SK_PRF || root || PUB_SEED
//
// These are stateful signatures. Signing with the same index twice breaks
// security. `sign` returns the secret key with the next index, and the
// caller must store it durably before releasing the signature.
//
// Plain loops and fixed-size arrays only, so the file builds with both
// rustc and the Rattle Rust dialect.

use sha2::Sha256;
use sha2::Sha512;
use sha3::Sponge;

const SHA2: u8 = 0;
const SHAKE128: u8 = 1;
const SHAKE256: u8 = 2;

const ADDR_OTS: u32 = 0;
const ADDR_LTREE: u32 = 1;
const ADDR_HASHTREE: u32 = 2;

// The hash output is at most 64 bytes.
type Node = [u8; 64];

#[derive(Clone, Copy)]
pub struct Params {
    func: u8,
    pub n: usize,
    pad: usize,
    pub full_height: usize,
    pub tree_height: usize,
    pub d: usize,
    pub index_bytes: usize,
    wots_len: usize,
}

impl Params {
    fn new(func: u8, n: usize, full_height: usize, d: usize) -> Params {
        let pad = if n == 24 { 4 } else { n };
        let index_bytes = if d == 1 { 4 } else { (full_height + 7) / 8 };
        Params {
            func: func,
            n: n,
            pad: pad,
            full_height: full_height,
            tree_height: full_height / d,
            d: d,
            index_bytes: index_bytes,
            // w = 16: len_1 = 2n and len_2 = 3.
            wots_len: 2 * n + 3,
        }
    }

    pub fn sig_len(&self) -> usize {
        self.index_bytes + self.n + self.d * self.wots_len * self.n + self.full_height * self.n
    }

    pub fn pk_len(&self) -> usize {
        4 + 2 * self.n
    }

    pub fn sk_len(&self) -> usize {
        4 + self.index_bytes + 4 * self.n
    }

    pub fn seed_len(&self) -> usize {
        3 * self.n
    }
}

/// The hash function and output size of a block of OIDs. Both XMSS and
/// XMSS^MT list their sets in this order.
fn family(block: u32) -> Option<(u8, usize)> {
    if block == 0 {
        Some((SHA2, 32))
    } else if block == 1 {
        Some((SHA2, 64))
    } else if block == 2 {
        Some((SHAKE128, 32))
    } else if block == 3 {
        Some((SHAKE256, 64))
    } else if block == 4 {
        Some((SHA2, 24))
    } else if block == 5 {
        Some((SHAKE256, 32))
    } else if block == 6 {
        Some((SHAKE256, 24))
    } else {
        None
    }
}

/// The XMSS parameter set of an OID (RFC 8391 section 5.3, SP 800-208).
pub fn xmss_params(oid: u32) -> Option<Params> {
    if oid < 1 || oid > 0x15 {
        return None;
    }
    let (func, n) = match family((oid - 1) / 3) {
        Some(f) => f,
        None => return None,
    };
    let heights = [10usize, 16, 20];
    Some(Params::new(func, n, heights[((oid - 1) % 3) as usize], 1))
}

/// The XMSS^MT parameter set of an OID (RFC 8391 section 5.4, SP 800-208).
pub fn xmssmt_params(oid: u32) -> Option<Params> {
    if oid < 1 || oid > 0x38 {
        return None;
    }
    let (func, n) = match family((oid - 1) / 8) {
        Some(f) => f,
        None => return None,
    };
    let heights = [20usize, 20, 40, 40, 40, 60, 60, 60];
    let layers = [2usize, 4, 2, 4, 8, 3, 6, 12];
    let at = ((oid - 1) % 8) as usize;
    Some(Params::new(func, n, heights[at], layers[at]))
}

/// The hash of the concatenation of `parts`, in the first n bytes.
fn core_hash(p: &Params, parts: &[&[u8]]) -> Node {
    let mut out = [0u8; 64];
    if p.func == SHA2 && p.n == 64 {
        let mut h = Sha512::new();
        let mut i = 0;
        while i < parts.len() {
            h.update(parts[i]);
            i += 1;
        }
        out = h.finalize();
    } else if p.func == SHA2 {
        // n = 24 keeps the first 24 bytes of SHA-256.
        let mut h = Sha256::new();
        let mut i = 0;
        while i < parts.len() {
            h.update(parts[i]);
            i += 1;
        }
        let d = h.finalize();
        let mut i = 0;
        while i < p.n {
            out[i] = d[i];
            i += 1;
        }
    } else {
        let mut h = if p.func == SHAKE128 { Sponge::shake128() } else { Sponge::shake256() };
        let mut i = 0;
        while i < parts.len() {
            h.absorb(parts[i]);
            i += 1;
        }
        h.squeeze(&mut out[..p.n]);
    }
    out
}

/// toByte(x, len) into the start of a 64-byte buffer.
fn to_byte(x: u64, len: usize) -> Node {
    let mut out = [0u8; 64];
    let mut v = x;
    let mut i = len;
    while i > 0 {
        i -= 1;
        out[i] = v as u8;
        v >>= 8;
    }
    out
}

fn addr_bytes(addr: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 8 {
        out[4 * i] = (addr[i] >> 24) as u8;
        out[4 * i + 1] = (addr[i] >> 16) as u8;
        out[4 * i + 2] = (addr[i] >> 8) as u8;
        out[4 * i + 3] = addr[i] as u8;
        i += 1;
    }
    out
}

/// PRF(key, addr) = H(toByte(3) || key || addr).
fn prf(p: &Params, key: &[u8], input: &[u8; 32]) -> Node {
    let pad = to_byte(3, p.pad);
    let parts: [&[u8]; 3] = [&pad[..p.pad], key, input];
    core_hash(p, &parts)
}

/// PRF_keygen(key, pub_seed || addr) = H(toByte(4) || key || pub_seed || addr).
fn prf_keygen(p: &Params, key: &[u8], pub_seed: &[u8], addr: &[u32; 8]) -> Node {
    let pad = to_byte(4, p.pad);
    let ab = addr_bytes(addr);
    let parts: [&[u8]; 4] = [&pad[..p.pad], key, pub_seed, &ab];
    core_hash(p, &parts)
}

/// H_msg = H(toByte(2) || r || root || toByte(idx, n) || msg).
fn hash_message(p: &Params, r: &[u8], root: &[u8], idx: u64, msg: &[u8]) -> Node {
    let pad = to_byte(2, p.pad);
    let ib = to_byte(idx, p.n);
    let parts: [&[u8]; 5] = [&pad[..p.pad], r, root, &ib[..p.n], msg];
    core_hash(p, &parts)
}

/// The keyed hash F of RFC 8391 section 2.5 (with its key and bitmask).
fn thash_f(p: &Params, x: &[u8], pub_seed: &[u8], addr: &mut [u32; 8]) -> Node {
    addr[7] = 0;
    let key = prf(p, pub_seed, &addr_bytes(addr));
    addr[7] = 1;
    let mask = prf(p, pub_seed, &addr_bytes(addr));
    let mut m = [0u8; 64];
    let mut i = 0;
    while i < p.n {
        m[i] = x[i] ^ mask[i];
        i += 1;
    }
    let pad = to_byte(0, p.pad);
    let parts: [&[u8]; 3] = [&pad[..p.pad], &key[..p.n], &m[..p.n]];
    core_hash(p, &parts)
}

/// RAND_HASH (Algorithm 7) on two n-byte nodes.
fn thash_h(p: &Params, left: &[u8], right: &[u8], pub_seed: &[u8], addr: &mut [u32; 8]) -> Node {
    addr[7] = 0;
    let key = prf(p, pub_seed, &addr_bytes(addr));
    addr[7] = 1;
    let mask0 = prf(p, pub_seed, &addr_bytes(addr));
    addr[7] = 2;
    let mask1 = prf(p, pub_seed, &addr_bytes(addr));
    let mut l = [0u8; 64];
    let mut r = [0u8; 64];
    let mut i = 0;
    while i < p.n {
        l[i] = left[i] ^ mask0[i];
        r[i] = right[i] ^ mask1[i];
        i += 1;
    }
    let pad = to_byte(1, p.pad);
    let parts: [&[u8]; 4] = [&pad[..p.pad], &key[..p.n], &l[..p.n], &r[..p.n]];
    core_hash(p, &parts)
}

/// The chaining function (Algorithm 2): `steps` applications of F to x,
/// starting at position `start`.
fn gen_chain(p: &Params, x: &[u8], start: u32, steps: u32, pub_seed: &[u8], addr: &mut [u32; 8]) -> Node {
    let mut out = [0u8; 64];
    let mut i = 0;
    while i < p.n {
        out[i] = x[i];
        i += 1;
    }
    let mut at = start;
    while at < start + steps && at < 16 {
        addr[6] = at;
        out = thash_f(p, &out, pub_seed, addr);
        at += 1;
    }
    out
}

/// The base-16 digits of an n-byte message, then its checksum digits.
fn chain_lengths(p: &Params, msg: &[u8]) -> Vec<u32> {
    let mut out = Vec::new();
    let mut csum = 0u32;
    let mut i = 0;
    while i < p.n {
        let hi = (msg[i] >> 4) as u32;
        let lo = (msg[i] & 15) as u32;
        out.push(hi);
        out.push(lo);
        csum += 15 - hi;
        csum += 15 - lo;
        i += 1;
    }
    // The checksum fits in 12 bits, which are three base-16 digits.
    out.push((csum >> 8) & 15);
    out.push((csum >> 4) & 15);
    out.push(csum & 15);
    out
}

fn put(dst: &mut [u8], at: usize, src: &[u8], n: usize) {
    let mut i = 0;
    while i < n {
        dst[at + i] = src[i];
        i += 1;
    }
}

/// WOTS_pkFromSig (Algorithm 6).
fn wots_pk_from_sig(p: &Params, sig: &[u8], msg: &[u8], pub_seed: &[u8], addr: &mut [u32; 8]) -> Vec<u8> {
    let lengths = chain_lengths(p, msg);
    let mut pk = vec![0u8; p.wots_len * p.n];
    let mut i = 0;
    while i < p.wots_len {
        addr[5] = i as u32;
        let node = gen_chain(p, &sig[i * p.n..(i + 1) * p.n], lengths[i], 15 - lengths[i], pub_seed, addr);
        put(&mut pk, i * p.n, &node, p.n);
        i += 1;
    }
    pk
}

/// The WOTS+ secret key element of one chain, from SK_SEED.
fn wots_secret(p: &Params, sk_seed: &[u8], pub_seed: &[u8], addr: &mut [u32; 8], chain: usize) -> Node {
    addr[5] = chain as u32;
    addr[6] = 0;
    addr[7] = 0;
    prf_keygen(p, sk_seed, pub_seed, addr)
}

/// WOTS_genPK (Algorithm 4), with the secret key derived from SK_SEED.
fn wots_pkgen(p: &Params, sk_seed: &[u8], pub_seed: &[u8], addr: &mut [u32; 8]) -> Vec<u8> {
    let mut pk = vec![0u8; p.wots_len * p.n];
    let mut i = 0;
    while i < p.wots_len {
        let s = wots_secret(p, sk_seed, pub_seed, addr, i);
        let node = gen_chain(p, &s, 0, 15, pub_seed, addr);
        put(&mut pk, i * p.n, &node, p.n);
        i += 1;
    }
    pk
}

/// WOTS_sign (Algorithm 5), appended to `out`.
fn wots_sign(p: &Params, out: &mut Vec<u8>, msg: &[u8], sk_seed: &[u8], pub_seed: &[u8], addr: &mut [u32; 8]) {
    let lengths = chain_lengths(p, msg);
    let mut i = 0;
    while i < p.wots_len {
        let s = wots_secret(p, sk_seed, pub_seed, addr, i);
        let node = gen_chain(p, &s, 0, lengths[i], pub_seed, addr);
        let mut j = 0;
        while j < p.n {
            out.push(node[j]);
            j += 1;
        }
        i += 1;
    }
}

/// ltree (Algorithm 8). Consumes the WOTS+ public key.
fn l_tree(p: &Params, pk: &mut Vec<u8>, pub_seed: &[u8], addr: &mut [u32; 8]) -> Node {
    let n = p.n;
    let mut l = p.wots_len;
    let mut height = 0u32;
    addr[5] = height;
    while l > 1 {
        let parents = l / 2;
        let mut i = 0;
        while i < parents {
            addr[6] = i as u32;
            let mut left = [0u8; 64];
            let mut right = [0u8; 64];
            put(&mut left, 0, &pk[2 * i * n..(2 * i + 1) * n], n);
            put(&mut right, 0, &pk[(2 * i + 1) * n..(2 * i + 2) * n], n);
            let node = thash_h(p, &left, &right, pub_seed, addr);
            put(pk, i * n, &node, n);
            i += 1;
        }
        if l % 2 == 1 {
            let mut last = [0u8; 64];
            put(&mut last, 0, &pk[(l - 1) * n..l * n], n);
            put(pk, (l / 2) * n, &last, n);
            l = l / 2 + 1;
        } else {
            l = l / 2;
        }
        height += 1;
        addr[5] = height;
    }
    let mut leaf = [0u8; 64];
    put(&mut leaf, 0, &pk[0..n], n);
    leaf
}

/// The root that a leaf and its authentication path lead to (the loop of
/// Algorithm 13).
fn compute_root(p: &Params, leaf: &Node, leaf_idx: u64, auth: &[u8], pub_seed: &[u8], addr: &mut [u32; 8]) -> Node {
    let n = p.n;
    let mut node = *leaf;
    let mut idx = leaf_idx;
    let mut k = 0;
    while k < p.tree_height {
        addr[5] = k as u32;
        addr[6] = (idx >> 1) as u32;
        let sibling = &auth[k * n..(k + 1) * n];
        if idx % 2 == 1 {
            node = thash_h(p, sibling, &node, pub_seed, addr);
        } else {
            node = thash_h(p, &node, sibling, pub_seed, addr);
        }
        idx >>= 1;
        k += 1;
    }
    node
}

fn read_be(bytes: &[u8]) -> u64 {
    let mut v = 0u64;
    let mut i = 0;
    while i < bytes.len() {
        v = (v << 8) | (bytes[i] as u64);
        i += 1;
    }
    v
}

fn set_tree(addr: &mut [u32; 8], layer: usize, tree: u64) {
    addr[0] = layer as u32;
    addr[1] = (tree >> 32) as u32;
    addr[2] = tree as u32;
}

/// XMSS_verify and XMSSMT_verify (Algorithms 14 and 17) on keys and
/// signatures without the OID.
fn core_verify(p: &Params, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let n = p.n;
    if pk.len() != 2 * n || sig.len() != p.sig_len() {
        return false;
    }
    let pub_root = &pk[0..n];
    let pub_seed = &pk[n..2 * n];
    let mut idx = read_be(&sig[0..p.index_bytes]);
    if p.full_height < 64 && (idx >> p.full_height as u32) != 0 {
        return false;
    }
    let r = &sig[p.index_bytes..p.index_bytes + n];
    let mut root = hash_message(p, r, pub_root, idx, msg);
    let mut at = p.index_bytes + n;
    let wots_bytes = p.wots_len * n;
    let mask = (1u64 << p.tree_height as u32) - 1;
    let mut layer = 0;
    while layer < p.d {
        let leaf_idx = idx & mask;
        idx >>= p.tree_height as u32;
        let mut ots = [0u32; 8];
        let mut ltree = [0u32; 8];
        let mut node = [0u32; 8];
        set_tree(&mut ots, layer, idx);
        set_tree(&mut ltree, layer, idx);
        set_tree(&mut node, layer, idx);
        ots[3] = ADDR_OTS;
        ltree[3] = ADDR_LTREE;
        node[3] = ADDR_HASHTREE;
        ots[4] = leaf_idx as u32;
        ltree[4] = leaf_idx as u32;
        let mut wots_pk = wots_pk_from_sig(p, &sig[at..at + wots_bytes], &root, pub_seed, &mut ots);
        at += wots_bytes;
        let leaf = l_tree(p, &mut wots_pk, pub_seed, &mut ltree);
        root = compute_root(p, &leaf, leaf_idx, &sig[at..at + p.tree_height * n], pub_seed, &mut node);
        at += p.tree_height * n;
        layer += 1;
    }
    let mut diff = 0u8;
    let mut i = 0;
    while i < n {
        diff |= root[i] ^ pub_root[i];
        i += 1;
    }
    diff == 0
}

fn oid_of(bytes: &[u8]) -> u32 {
    read_be(&bytes[0..4]) as u32
}

/// Verifies an XMSS signature under pk = OID || root || PUB_SEED.
pub fn xmss_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() < 4 {
        return false;
    }
    match xmss_params(oid_of(pk)) {
        Some(p) => core_verify(&p, &pk[4..], msg, sig),
        None => false,
    }
}

/// Verifies an XMSS^MT signature under pk = OID || root || PUB_SEED.
pub fn xmssmt_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() < 4 {
        return false;
    }
    match xmssmt_params(oid_of(pk)) {
        Some(p) => core_verify(&p, &pk[4..], msg, sig),
        None => false,
    }
}

/// treeHash (Algorithm 9) over one whole subtree. Returns its root and the
/// authentication path of `leaf_idx`.
fn treehash(p: &Params, sk_seed: &[u8], pub_seed: &[u8], leaf_idx: u64, layer: usize, tree: u64) -> (Node, Vec<u8>) {
    let n = p.n;
    let mut auth = vec![0u8; p.tree_height * n];
    let mut stack = [[0u8; 64]; 21];
    let mut heights = [0usize; 21];
    let mut offset = 0;
    let mut ots = [0u32; 8];
    let mut ltree = [0u32; 8];
    let mut node = [0u32; 8];
    set_tree(&mut ots, layer, tree);
    set_tree(&mut ltree, layer, tree);
    set_tree(&mut node, layer, tree);
    ots[3] = ADDR_OTS;
    ltree[3] = ADDR_LTREE;
    node[3] = ADDR_HASHTREE;
    let leaves = 1u64 << p.tree_height as u32;
    let mut idx = 0u64;
    while idx < leaves {
        ltree[4] = idx as u32;
        ots[4] = idx as u32;
        let mut wots_pk = wots_pkgen(p, sk_seed, pub_seed, &mut ots);
        stack[offset] = l_tree(p, &mut wots_pk, pub_seed, &mut ltree);
        heights[offset] = 0;
        offset += 1;
        if (leaf_idx ^ 1) == idx {
            put(&mut auth, 0, &stack[offset - 1], n);
        }
        while offset >= 2 && heights[offset - 1] == heights[offset - 2] {
            let h = heights[offset - 1];
            let tree_idx = idx >> (h as u32 + 1);
            node[5] = h as u32;
            node[6] = tree_idx as u32;
            let left = stack[offset - 2];
            let right = stack[offset - 1];
            stack[offset - 2] = thash_h(p, &left, &right, pub_seed, &mut node);
            offset -= 1;
            heights[offset - 1] = h + 1;
            if h + 1 < p.tree_height && ((leaf_idx >> (h as u32 + 1)) ^ 1) == tree_idx {
                put(&mut auth, (h + 1) * n, &stack[offset - 1], n);
            }
        }
        idx += 1;
    }
    (stack[0], auth)
}

fn push_all(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut i = 0;
    while i < bytes.len() {
        out.push(bytes[i]);
        i += 1;
    }
}

fn push_oid(out: &mut Vec<u8>, oid: u32) {
    out.push((oid >> 24) as u8);
    out.push((oid >> 16) as u8);
    out.push((oid >> 8) as u8);
    out.push(oid as u8);
}

/// Key generation from seed = SK_SEED || SK_PRF || PUB_SEED (3n bytes).
fn core_keygen(p: &Params, oid: u32, seed: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let n = p.n;
    if seed.len() != 3 * n {
        return None;
    }
    let sk_seed = &seed[0..n];
    let pub_seed = &seed[2 * n..3 * n];
    let (root, _) = treehash(p, sk_seed, pub_seed, 0, p.d - 1, 0);
    let mut pk = Vec::new();
    push_oid(&mut pk, oid);
    push_all(&mut pk, &root[..n]);
    push_all(&mut pk, pub_seed);
    let mut sk = Vec::new();
    push_oid(&mut sk, oid);
    let mut i = 0;
    while i < p.index_bytes {
        sk.push(0);
        i += 1;
    }
    push_all(&mut sk, &seed[0..2 * n]);
    push_all(&mut sk, &root[..n]);
    push_all(&mut sk, pub_seed);
    Some((pk, sk))
}

/// Signs with the index stored in sk. Returns the signature and the
/// secret key for the next index, or None once the key is used up.
fn core_sign(p: &Params, sk: &[u8], msg: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let n = p.n;
    if sk.len() != p.sk_len() {
        return None;
    }
    let ib = p.index_bytes;
    let start_idx = read_be(&sk[4..4 + ib]);
    if (start_idx >> p.full_height as u32) != 0 {
        return None;
    }
    let sk_seed = &sk[4 + ib..4 + ib + n];
    let sk_prf = &sk[4 + ib + n..4 + ib + 2 * n];
    let pub_root = &sk[4 + ib + 2 * n..4 + ib + 3 * n];
    let pub_seed = &sk[4 + ib + 3 * n..4 + ib + 4 * n];

    let mut next = Vec::new();
    push_all(&mut next, &sk[0..4]);
    let nb = to_byte(start_idx + 1, ib);
    push_all(&mut next, &nb[..ib]);
    push_all(&mut next, &sk[4 + ib..]);

    let mut sig = Vec::new();
    push_all(&mut sig, &sk[4..4 + ib]);
    let mut idx32 = [0u8; 32];
    let ibytes = to_byte(start_idx, 32);
    put(&mut idx32, 0, &ibytes, 32);
    let r = prf(p, sk_prf, &idx32);
    push_all(&mut sig, &r[..n]);
    let mut root = hash_message(p, &r[..n], pub_root, start_idx, msg);
    let mask = (1u64 << p.tree_height as u32) - 1;
    let mut idx = start_idx;
    let mut layer = 0;
    while layer < p.d {
        let leaf_idx = idx & mask;
        idx >>= p.tree_height as u32;
        let mut ots = [0u32; 8];
        set_tree(&mut ots, layer, idx);
        ots[3] = ADDR_OTS;
        ots[4] = leaf_idx as u32;
        wots_sign(p, &mut sig, &root, sk_seed, pub_seed, &mut ots);
        let (subroot, auth) = treehash(p, sk_seed, pub_seed, leaf_idx, layer, idx);
        push_all(&mut sig, &auth);
        root = subroot;
        layer += 1;
    }
    Some((sig, next))
}

/// XMSS key generation from a 3n-byte seed. Returns (pk, sk).
pub fn xmss_keygen(oid: u32, seed: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    match xmss_params(oid) {
        Some(p) => core_keygen(&p, oid, seed),
        None => None,
    }
}

/// XMSS^MT key generation from a 3n-byte seed. Returns (pk, sk).
pub fn xmssmt_keygen(oid: u32, seed: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    match xmssmt_params(oid) {
        Some(p) => core_keygen(&p, oid, seed),
        None => None,
    }
}

/// XMSS_sign (Algorithm 12). Returns (signature, next secret key).
pub fn xmss_sign(sk: &[u8], msg: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if sk.len() < 4 {
        return None;
    }
    match xmss_params(oid_of(sk)) {
        Some(p) => core_sign(&p, sk, msg),
        None => None,
    }
}

/// XMSSMT_sign (Algorithm 16). Returns (signature, next secret key).
pub fn xmssmt_sign(sk: &[u8], msg: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if sk.len() < 4 {
        return None;
    }
    match xmssmt_params(oid_of(sk)) {
        Some(p) => core_sign(&p, sk, msg),
        None => None,
    }
}
