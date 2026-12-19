// SHRINCS, the hash-based signature scheme of Bitcoin's draft BIP 363,
// version 0.2.0: key generation, signing with and without state, and
// verification.
//
// Ported from the specification and its Python reference, impl/shrincs.py in
// https://github.com/SHRINCS/shrincs-bip at commit 72c56c1 (CC0-1.0 OR
// MIT). The names in capitals and the function names in the comments are
// theirs.
//
// One key pair signs in two ways:
//
//   - stateful, with a WOTS+C one-time key at a leaf of a hash tree (FXMSS).
//     These signatures are 548 to 4615 bytes long.
//   - stateless, with SLH-DSA under a parameter set that FIPS 205 does not
//     have (h = 45, d = 5, a = 13, k = 10). These take 5777 bytes. The slhdsa
//     crate does this part. The limit is 2^40 signatures for each key.
//
//   sk = sk_seed || sk_prf || pk_seed || sl_root || shape || depth || sf_root
//   pk = pk_seed || sl_root || sf_root
//
// Signing two messages with the same counter breaks the security of the key.
// `shrincs_sign` returns the next counter, and the caller must store it
// durably before releasing the signature. Whoever is not sure of the counter,
// for instance after restoring a backup, must sign without state.
//
// No branch or index depends on a secret. The time to sign does depend on the
// message and its digest, the counter and the structure of the tree.
//
// There is no random bit generator here: the caller supplies the key seed,
// and the optional randomness of stateless signatures.
//
// Plain loops and fixed-size arrays only, so the file builds with both
// rustc and the Rattle Rust dialect.

use sha2::Sha256;
use slhdsa::SHRINCS_STATELESS;

/// Length of every seed, hash value and tree node.
const N: usize = 16;

pub const SEED_LEN: usize = 48;
pub const SK_LEN: usize = 82;
pub const PK_LEN: usize = 48;
/// Length of a stateless signature.
pub const SL_SIG_LEN: usize = 5777;
// Length of a WOTS+C signature: the counter and the chain values.
const WOTS_SIG_LEN: usize = 2 + CHAINS * N;

/// Tree shape with one leaf at each depth, for few but short signatures.
pub const UNBALANCED: u8 = 0;
/// Tree shape with all the leaves at the same depth.
pub const BALANCED: u8 = 1;
/// Deepest balanced tree.
pub const MAX_BALANCED_DEPTH: usize = 32;

// FXMSS_HEIGHT, the height of the root of every stateful tree. Heights count
// down from it, so a leaf at depth d has height 255 - d. The first byte of a
// stateful signature is the height of its leaf, and 255 marks a stateless one.
const ROOT_HEIGHT: usize = 255;

// WOTS+C: 32 chains of 15 steps, and the sum that the digits of a message
// must have.
const CHAINS: usize = 32;
const LAST: u32 = 15;
const DIGIT_SUM: u32 = 240;

// Address types of the stateful component.
const WOTS_HASH: u8 = 16;
const WOTS_PK: u8 = 17;
const TREE: u8 = 18;
const WOTS_PRF: u8 = 21;
const WOTS_GRIND: u8 = 22;

type Node = [u8; N];

fn copy(dst: &mut [u8], src: &[u8]) {
    let mut i = 0;
    while i < dst.len() {
        dst[i] = src[i];
        i += 1;
    }
}

fn push_all(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut i = 0;
    while i < bytes.len() {
        out.push(bytes[i]);
        i += 1;
    }
}

// Whether two strings of the same length are equal. Always reads all of both.
fn same(a: &[u8], b: &[u8]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

fn put_be(dst: &mut [u8], v: u64) {
    let mut x = v;
    let mut i = dst.len();
    while i > 0 {
        i -= 1;
        dst[i] = x as u8;
        x >>= 8;
    }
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

// A 22-byte address is the height of a tree node (1 byte), its index (8), a
// type (1), then three 4-byte words whose meaning depends on the type.
#[derive(Clone, Copy)]
struct Address {
    bytes: [u8; 22],
}

impl Address {
    fn new(height: usize, index: u64, kind: u8) -> Address {
        let mut bytes = [0u8; 22];
        bytes[0] = height as u8;
        put_be(&mut bytes[1..9], index);
        bytes[9] = kind;
        Address { bytes: bytes }
    }

    // Sets word 0, 1 or 2.
    fn set(&mut self, word: usize, v: u32) {
        put_be(&mut self.bytes[10 + 4 * word..14 + 4 * word], v as u64);
    }
}

// The hash state that has absorbed pk_seed, padded to a full block.
fn seeded(pk_seed: &[u8]) -> Sha256 {
    let zeros = [0u8; 64 - N];
    let mut h = Sha256::new();
    h.update(pk_seed);
    h.update(&zeros);
    h
}

// T_sf, F and H, and also PRF, which hashes sk_seed in the place of `m`.
fn thash(base: &Sha256, adrs: &Address, m: &[u8]) -> Node {
    let mut h = *base;
    h.update(&adrs.bytes);
    h.update(m);
    let d = h.finalize();
    let mut out = [0u8; N];
    copy(&mut out, &d[0..N]);
    out
}

/// wots_c_chain_iter: hashes a chain value from step `start` to step `stop`.
/// The address has the type WOTS_HASH and the chain set.
fn chain(base: &Sha256, x: &[u8], start: u32, stop: u32, adrs: &mut Address) -> Node {
    let mut node = [0u8; N];
    copy(&mut node, x);
    let mut j = start;
    while j < stop {
        adrs.set(2, j);
        node = thash(base, adrs, &node);
        j += 1;
    }
    node
}

/// wots_c_map_digest: the base-16 digits that a counter gives a message, or
/// None if they don't have the right sum.
fn digits(base: &Sha256, digest: &[u8], height: usize, index: u64, counter: u32) -> Option<[u32; CHAINS]> {
    // H_grind stops after the address type, and pads the counter to 10 bytes.
    let adrs = Address::new(height, index, WOTS_GRIND);
    let mut tail = [0u8; 10];
    put_be(&mut tail, counter as u64);
    let mut h = *base;
    h.update(&adrs.bytes[0..10]);
    h.update(digest);
    h.update(&tail);
    let d = h.finalize();
    let mut out = [0u32; CHAINS];
    let mut sum = 0;
    let mut i = 0;
    while i < N {
        out[2 * i] = (d[i] >> 4) as u32;
        out[2 * i + 1] = (d[i] & 15) as u32;
        sum += out[2 * i] + out[2 * i + 1];
        i += 1;
    }
    if sum == DIGIT_SUM {
        Some(out)
    } else {
        None
    }
}

// The secrets and the public values of a stateful key that its leaves need.
#[derive(Clone, Copy)]
struct Tree {
    base: Sha256,
    sk_seed: Node,
    shape: u8,
    depth: u8,
}

fn new_tree(pk_seed: &[u8], sk_seed: &[u8], shape: u8, depth: u8) -> Tree {
    let mut t = Tree { base: seeded(pk_seed), sk_seed: [0u8; N], shape: shape, depth: depth };
    copy(&mut t.sk_seed, sk_seed);
    t
}

// The start of a chain, derived from sk_seed. The shape and the depth are part
// of the address, so that trees of different structure share no keys.
fn chain_start(t: &Tree, height: usize, index: u64, i: usize) -> Node {
    let mut adrs = Address::new(height, index, WOTS_PRF);
    adrs.set(0, ((t.shape as u32) << 24) | ((t.depth as u32) << 16));
    adrs.set(1, i as u32);
    thash(&t.base, &adrs, &t.sk_seed)
}

/// wots_c_pubkey_gen: the public key of the leaf at a height and index.
fn leaf(t: &Tree, height: usize, index: u64) -> Node {
    let mut ends = [0u8; CHAINS * N];
    let mut adrs = Address::new(height, index, WOTS_HASH);
    let mut i = 0;
    while i < CHAINS {
        adrs.set(1, i as u32);
        let start = chain_start(t, height, index, i);
        let end = chain(&t.base, &start, 0, LAST, &mut adrs);
        copy(&mut ends[i * N..(i + 1) * N], &end);
        i += 1;
    }
    thash(&t.base, &Address::new(height, index, WOTS_PK), &ends)
}

/// wots_c_sign, with wots_c_grind_to_constant_sum. Signs with the lowest
/// counter that gives the right sum. About one in 66 does, so it is
/// practically impossible that none of the 2^16 counters works, which returns
/// None.
fn leaf_sign(t: &Tree, digest: &[u8], height: usize, index: u64) -> Option<Vec<u8>> {
    let mut counter = 0u32;
    while counter < 0x10000 {
        match digits(&t.base, digest, height, index, counter) {
            Some(d) => {
                let mut sig = Vec::new();
                sig.push((counter >> 8) as u8);
                sig.push(counter as u8);
                let mut adrs = Address::new(height, index, WOTS_HASH);
                let mut i = 0;
                while i < CHAINS {
                    adrs.set(1, i as u32);
                    let start = chain_start(t, height, index, i);
                    push_all(&mut sig, &chain(&t.base, &start, 0, d[i], &mut adrs));
                    i += 1;
                }
                return Some(sig);
            }
            None => {
                counter += 1;
            }
        }
    }
    None
}

/// wots_c_pubkey_from_sig. `sig` is WOTS_SIG_LEN bytes long. Returns None if
/// its counter does not give the right sum.
fn leaf_from_sig(base: &Sha256, sig: &[u8], digest: &[u8], height: usize, index: u64) -> Option<Node> {
    let counter = read_be(&sig[0..2]) as u32;
    match digits(base, digest, height, index, counter) {
        Some(d) => {
            let mut ends = [0u8; CHAINS * N];
            let mut adrs = Address::new(height, index, WOTS_HASH);
            let mut i = 0;
            while i < CHAINS {
                adrs.set(1, i as u32);
                let end = chain(base, &sig[2 + i * N..2 + (i + 1) * N], d[i], LAST, &mut adrs);
                copy(&mut ends[i * N..(i + 1) * N], &end);
                i += 1;
            }
            Some(thash(base, &Address::new(height, index, WOTS_PK), &ends))
        }
        None => None,
    }
}

// Hashes two nodes into their parent, which is at `height` and `index`.
fn parent(base: &Sha256, left: &[u8], right: &[u8], height: usize, index: u64) -> Node {
    let mut pair = [0u8; 2 * N];
    copy(&mut pair[0..N], left);
    copy(&mut pair[N..2 * N], right);
    thash(base, &Address::new(height, index, TREE), &pair)
}

/// fxmss_node for the root of an unbalanced tree, from the bottom up. This
/// tree has a leaf of index 1 at every depth, and one more of index 0 at the
/// bottom. Also writes the authentication path of the leaf at `at` and
/// `index` to `auth`, which is the second half of fxmss_sign.
fn unbalanced_root(t: &Tree, at: usize, index: u64, auth: &mut [u8]) -> Node {
    let mut height = ROOT_HEIGHT - t.depth as usize;
    let mut node = leaf(t, height, 0);
    while height < ROOT_HEIGHT {
        let right = leaf(t, height, 1);
        if height >= at {
            let level = height - at;
            let sibling = if level == 0 && index == 1 { node } else { right };
            copy(&mut auth[level * N..(level + 1) * N], &sibling);
        }
        height += 1;
        node = parent(&t.base, &node, &right, height, 0);
    }
    node
}

/// fxmss_node for the root of a balanced tree: one pass over the leaves with
/// a stack of pending left nodes. Also writes the authentication path of leaf
/// `target` to `auth`, which is the second half of fxmss_sign.
fn balanced_root(t: &Tree, target: u64, auth: &mut [u8]) -> Node {
    let depth = t.depth as usize;
    let bottom = ROOT_HEIGHT - depth;
    let mut stack = [0u8; MAX_BALANCED_DEPTH * N];
    let mut node = [0u8; N];
    let leaves = 1u64 << depth as u32;
    let mut i = 0u64;
    while i < leaves {
        node = leaf(t, bottom, i);
        // `node` is node `index`, `level` levels above the leaves. A left node
        // waits on the stack; a right node is hashed with its waiting sibling.
        let mut level = 0;
        let mut index = i;
        let mut climbing = true;
        while climbing && level < depth {
            if (index ^ 1) == (target >> level as u32) {
                copy(&mut auth[level * N..(level + 1) * N], &node);
            }
            if index & 1 == 0 {
                copy(&mut stack[level * N..(level + 1) * N], &node);
                climbing = false;
            } else {
                index >>= 1;
                node = parent(&t.base, &stack[level * N..(level + 1) * N], &node, bottom + level + 1, index);
                level += 1;
            }
        }
        i += 1;
    }
    // The last leaf climbs all the way up.
    node
}

/// Whether this version of SHRINCS has trees of this shape and depth.
fn known_structure(shape: u8, depth: u8) -> bool {
    if depth == 0 {
        return false;
    }
    shape == UNBALANCED || (shape == BALANCED && depth as usize <= MAX_BALANCED_DEPTH)
}

// The number of leaves of a known structure.
fn leaf_count(shape: u8, depth: u8) -> u64 {
    if shape == UNBALANCED {
        depth as u64 + 1
    } else {
        1u64 << depth as u32
    }
}

/// shrincs_sf_leaf_select for a counter below leaf_count. Returns the index
/// and the height of the leaf.
fn select_leaf(shape: u8, depth: u8, counter: u64) -> (u64, usize) {
    let bottom = ROOT_HEIGHT - depth as usize;
    if shape == BALANCED {
        (counter, bottom)
    } else if counter == depth as u64 {
        (0, bottom)
    } else {
        (1, ROOT_HEIGHT - 1 - counter as usize)
    }
}

// Length of the leaf index in a signature: enough bytes for min(depth, 32)
// bits.
fn index_len(depth: usize) -> usize {
    if depth < 32 {
        (depth + 7) / 8
    } else {
        4
    }
}

/// Length of a stateful signature with a leaf at this depth, 1 to 255.
pub fn sf_sig_len(depth: u8) -> usize {
    1 + N + index_len(depth as usize) + WOTS_SIG_LEN + depth as usize * N
}

// 0 || len(ctx) || ctx || root || m. Each component signs the root of the
// other one, in the message format of SLH-DSA.
fn bound_message(ctx: &[u8], root: &[u8], m: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0);
    out.push(ctx.len() as u8);
    push_all(&mut out, ctx);
    push_all(&mut out, root);
    push_all(&mut out, m);
    out
}

// The height and index of a leaf, as the message hashes take them.
fn position(height: usize, index: u64) -> [u8; 9] {
    let mut p = [0u8; 9];
    p[0] = height as u8;
    put_be(&mut p[1..9], index);
    p
}

/// PRF_msg_sf: the randomizer R of a stateful signature.
fn prf_msg(sk_prf: &[u8], pk_seed: &[u8], place: &[u8; 9], bound: &[u8]) -> Node {
    // The padding keeps these keys apart from those of the stateless part.
    let mut key = [0xffu8; 64];
    copy(&mut key[0..N], sk_prf);
    let parts: [&[u8]; 3] = [pk_seed, place, bound];
    let d = sha2::hmac_sha256(&key, &parts);
    let mut out = [0u8; N];
    copy(&mut out, &d[0..N]);
    out
}

/// H_msg_sf: the digest that a leaf signs.
fn h_msg(r: &[u8], pk_seed: &[u8], sf_root: &[u8], place: &[u8; 9], bound: &[u8]) -> [u8; 32] {
    let mut inner = Sha256::new();
    inner.update(r);
    inner.update(pk_seed);
    inner.update(sf_root);
    inner.update(place);
    inner.update(bound);
    let d = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(r);
    outer.update(pk_seed);
    outer.update(&d);
    outer.update(place);
    outer.finalize()
}

/// shrincs_keygen, from a 48-byte random seed, which is sk_seed || sk_prf ||
/// pk_seed. Returns (sk, pk), or None for a seed of another length or an
/// unknown tree structure.
///
/// An UNBALANCED tree of depth d, 1 to 255, has d + 1 stateful signatures. The
/// first one is 548 bytes long, and each is 16 or 17 bytes longer than the one
/// before. A BALANCED tree of depth d, 1 to 32, has 2^d, all of the same
/// length. It takes 2^d one-time key generations to make the key, and again
/// for every stateful signature, so only small depths are practical: the
/// specification names 8 to 20.
pub fn shrincs_keygen(seed: &[u8], shape: u8, depth: u8) -> Option<(Vec<u8>, Vec<u8>)> {
    if seed.len() != SEED_LEN || !known_structure(shape, depth) {
        return None;
    }
    let sk_seed = &seed[0..N];
    let pk_seed = &seed[2 * N..3 * N];
    // The stateless secret key is the first 64 bytes of sk.
    let (mut sk, mut pk) = match slhdsa::slh_keygen_internal(&SHRINCS_STATELESS, sk_seed, &seed[N..2 * N], pk_seed) {
        Some(keys) => keys,
        None => return None,
    };
    let t = new_tree(pk_seed, sk_seed, shape, depth);
    let mut auth = [0u8; ROOT_HEIGHT * N];
    let sf_root = if shape == BALANCED {
        balanced_root(&t, 0, &mut auth)
    } else {
        unbalanced_root(&t, ROOT_HEIGHT - depth as usize, 0, &mut auth)
    };
    sk.push(shape);
    sk.push(depth);
    push_all(&mut sk, &sf_root);
    push_all(&mut pk, &sf_root);
    Some((sk, pk))
}

/// shrincs_pubkey_from_seckey, from the roots stored in sk.
pub fn shrincs_pubkey_from_seckey(sk: &[u8]) -> Option<Vec<u8>> {
    if sk.len() != SK_LEN {
        return None;
    }
    let mut pk = Vec::new();
    push_all(&mut pk, &sk[32..64]);
    push_all(&mut pk, &sk[66..82]);
    Some(pk)
}

/// Whether sk is what `shrincs_keygen` returns for the seed and the structure
/// inside it. The specification wants this check for every imported key.
/// It takes as long as key generation, so first refuse keys from elsewhere
/// that name a deeper balanced tree (sk[64] and sk[65]) than you can afford.
pub fn shrincs_check_seckey(sk: &[u8]) -> bool {
    if sk.len() != SK_LEN {
        return false;
    }
    match shrincs_keygen(&sk[0..SEED_LEN], sk[64], sk[65]) {
        Some((right, _)) => same(&right, sk),
        None => false,
    }
}

/// shrincs_sign. Returns the signature and the counter for the next one.
///
/// `state_ctr` is the number of stateful signatures that this key has made,
/// so 0 for a new key. The next counter is None once the tree is used up, and
/// with None, or a counter past the last leaf, the signature is stateless.
/// Store the next counter before releasing the signature, and never sign with
/// an old one again.
///
/// `opt_rand` is 16 random bytes for a stateless signature, or None for a
/// deterministic one. Stateful signatures are always deterministic.
///
/// Returns None if the context is longer than 255 bytes, `opt_rand` has the
/// wrong length, or sk has the wrong length or an unknown tree structure.
pub fn shrincs_sign(
    m: &[u8],
    ctx: &[u8],
    sk: &[u8],
    state_ctr: Option<u64>,
    opt_rand: Option<&[u8]>,
) -> Option<(Vec<u8>, Option<u64>)> {
    if ctx.len() > 255 || sk.len() != SK_LEN || !known_structure(sk[64], sk[65]) {
        return None;
    }
    let rand_len = match opt_rand {
        Some(r) => r.len(),
        None => N,
    };
    if rand_len != N {
        return None;
    }
    let shape = sk[64];
    let depth = sk[65];
    let leaves = leaf_count(shape, depth);
    let counter = match state_ctr {
        Some(c) => c,
        None => leaves,
    };
    if counter < leaves {
        let next = if counter + 1 < leaves { Some(counter + 1) } else { None };
        let sig = match sign_stateful(m, ctx, sk, counter) {
            Some(s) => s,
            None => return None,
        };
        return Some((sig, next));
    }
    let bound = bound_message(ctx, &sk[66..82], m);
    match slhdsa::slh_sign_internal(&SHRINCS_STATELESS, &bound, &sk[0..64], opt_rand) {
        Some(slh) => {
            let mut sig = Vec::new();
            sig.push(ROOT_HEIGHT as u8);
            push_all(&mut sig, &slh);
            Some((sig, None))
        }
        None => None,
    }
}

// The stateful half of shrincs_sign, for a counter below the leaf count.
fn sign_stateful(m: &[u8], ctx: &[u8], sk: &[u8], counter: u64) -> Option<Vec<u8>> {
    let pk_seed = &sk[32..48];
    let sl_root = &sk[48..64];
    let sf_root = &sk[66..82];
    let t = new_tree(pk_seed, &sk[0..16], sk[64], sk[65]);
    let (index, height) = select_leaf(t.shape, t.depth, counter);
    let depth = ROOT_HEIGHT - height;

    let bound = bound_message(ctx, sl_root, m);
    let place = position(height, index);
    let r = prf_msg(&sk[16..32], pk_seed, &place, &bound);
    let digest = h_msg(&r, pk_seed, sf_root, &place, &bound);
    let wots = match leaf_sign(&t, &digest, height, index) {
        Some(w) => w,
        None => return None,
    };
    let mut auth = [0u8; ROOT_HEIGHT * N];
    if t.shape == BALANCED {
        balanced_root(&t, index, &mut auth);
    } else {
        unbalanced_root(&t, height, index, &mut auth);
    }

    let mut sig = Vec::new();
    sig.push(height as u8);
    push_all(&mut sig, &r);
    push_all(&mut sig, &place[9 - index_len(depth)..9]);
    push_all(&mut sig, &wots);
    push_all(&mut sig, &auth[0..depth * N]);
    Some(sig)
}

/// shrincs_verify, for both kinds of signature. The signer's tree structure
/// plays no part: any leaf whose path leads to the root will do.
pub fn shrincs_verify(m: &[u8], sig: &[u8], ctx: &[u8], pk: &[u8]) -> bool {
    if ctx.len() > 255 || pk.len() != PK_LEN || sig.len() == 0 {
        return false;
    }
    let pk_seed = &pk[0..16];
    let sl_root = &pk[16..32];
    let sf_root = &pk[32..48];
    let height = sig[0] as usize;
    if height == ROOT_HEIGHT {
        let bound = bound_message(ctx, sf_root, m);
        return slhdsa::slh_verify_internal(&SHRINCS_STATELESS, &bound, &sig[1..sig.len()], &pk[0..32]);
    }

    let depth = ROOT_HEIGHT - height;
    if sig.len() != sf_sig_len(depth as u8) {
        return false;
    }
    let r = &sig[1..1 + N];
    let wots_at = 1 + N + index_len(depth);
    let auth_at = wots_at + WOTS_SIG_LEN;
    let index = read_be(&sig[1 + N..wots_at]);
    // From 32 levels on, every index that fits its four bytes is allowed.
    if depth < 32 && (index >> depth as u32) != 0 {
        return false;
    }
    let bound = bound_message(ctx, sl_root, m);
    let digest = h_msg(r, pk_seed, sf_root, &position(height, index), &bound);
    let base = seeded(pk_seed);
    let mut node = match leaf_from_sig(&base, &sig[wots_at..auth_at], &digest, height, index) {
        Some(n) => n,
        None => return false,
    };
    // fxmss_pubkey_from_sig.
    let mut at = index;
    let mut level = 0;
    while level < depth {
        let sibling = &sig[auth_at + level * N..auth_at + (level + 1) * N];
        let left = at & 1 == 0;
        at >>= 1;
        if left {
            node = parent(&base, &node, sibling, height + level + 1, at);
        } else {
            node = parent(&base, sibling, &node, height + level + 1, at);
        }
        level += 1;
    }
    same(&node, sf_root)
}
