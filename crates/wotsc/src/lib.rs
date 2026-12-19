// WOTS+C with w = 32 and BLAKE3, the one-time signature that Kaspa's proposed
// opcode OpWotsC (0xdd) verifies: public keys, signing and verification.
//
// Follows https://github.com/kaspanet/rusty-kaspa pull request 1201 at commit
// 9fed92b (ISC): crypto/txscript/src/opcodes/wots_c.rs for verification and
// benches/support/wots_c.rs there for signing. The pull request is open, so
// the format may still change. The idea is from section 5 of the SPHINCS+C
// paper, https://eprint.iacr.org/2022/778.
//
//   pk  = H(public_seed || 52 chain ends)
//   sk  = public_seed || 52 chain starts
//   sig = public_seed || 52 chain values || counter
//
// The pull request defines no format for secret keys. Its benchmark derives
// the chain starts and the public seed from a counter. Here they are the
// secret key, and the caller supplies them at random.
//
// A key signs one message. A second signature with the same key breaks its
// security, so the caller must record durably that the key is used before
// releasing the signature.
//
// No branch or index depends on a secret. The time to sign does depend on the
// message hash and the public seed, both of which the signature shows.
//
// Plain loops and fixed-size arrays only, so the file builds with both
// rustc and the Rattle Rust dialect.

/// Length of every seed, chain value and hash.
const N: usize = 32;
/// Number of chains: the 5-bit digits of 256 bits.
const CHAINS: usize = 52;
/// The last step of a chain.
const LAST: u32 = 31;
/// What the digits of a message hash have to add up to.
const DIGIT_SUM: u32 = 806;

pub const PK_LEN: usize = 32;
pub const SK_LEN: usize = N + CHAINS * N;
pub const SIG_LEN: usize = N + CHAINS * N + N;
pub const MSG_LEN: usize = 32;

fn copy(dst: &mut [u8], src: &[u8]) {
    let mut i = 0;
    while i < dst.len() {
        dst[i] = src[i];
        i += 1;
    }
}

/// The 52 digits of the challenge, or None if their sum is wrong. `counter`
/// is 32 bytes long.
fn digits(public_seed: &[u8], msg_hash: &[u8], counter: &[u8]) -> Option<[u32; CHAINS]> {
    let key = blake3::derive_key("Kaspa WOTS+C BLAKE3 message key v1".as_bytes(), &msg_hash[0..0]);
    let mut input = [0u8; 3 * N];
    copy(&mut input[0..N], public_seed);
    copy(&mut input[N..2 * N], msg_hash);
    copy(&mut input[2 * N..3 * N], counter);
    let d = blake3::keyed_hash(&key, &input);
    let mut out = [0u32; CHAINS];
    let mut sum = 0;
    let mut i = 0;
    while i < CHAINS {
        // The most significant bit comes first. The last digit is the last
        // bit of the hash and four zero bits.
        let at = 5 * i / 8;
        let next = if at + 1 < N { d[at + 1] as u32 } else { 0 };
        let window = ((d[at] as u32) << 8) | next;
        out[i] = (window >> (11 - (5 * i % 8)) as u32) & 31;
        sum += out[i];
        i += 1;
    }
    if sum == DIGIT_SUM {
        Some(out)
    } else {
        None
    }
}

/// Advances chain `index` from step `start` to step `stop`. Every step of
/// every chain has its own key.
fn advance(chain_key: &[u8; 32], public_seed: &[u8], x: &[u8], index: usize, start: u32, stop: u32) -> [u8; N] {
    let mut input = [0u8; 2 * N];
    copy(&mut input[0..N], public_seed);
    copy(&mut input[N..2 * N], x);
    let mut j = start;
    while j < stop {
        let step = [index as u8, j as u8];
        let d = blake3::keyed_hash(&blake3::derive_from(chain_key, &step), &input);
        copy(&mut input[N..2 * N], &d);
        j += 1;
    }
    let mut out = [0u8; N];
    copy(&mut out, &input[N..2 * N]);
    out
}

fn chain_key() -> [u8; 32] {
    blake3::context_key("Kaspa WOTS+C BLAKE3 chain key v1".as_bytes())
}

/// The public key for `ends`, which is the public seed and the chain ends.
fn compress(ends: &[u8; SK_LEN]) -> [u8; 32] {
    let key = blake3::derive_key("Kaspa WOTS+C BLAKE3 compression key v1".as_bytes(), &ends[0..0]);
    blake3::keyed_hash(&key, ends)
}

/// The public key for a secret key, which is any SK_LEN random bytes. Returns
/// None if the length is wrong. The public seed, the first 32 bytes, is in
/// the signature, so it must tell nothing about the rest.
pub fn wotsc_pubkey(sk: &[u8]) -> Option<[u8; 32]> {
    if sk.len() != SK_LEN {
        return None;
    }
    let public_seed = &sk[0..N];
    let chain_key = chain_key();
    let mut ends = [0u8; SK_LEN];
    copy(&mut ends[0..N], public_seed);
    let mut i = 0;
    while i < CHAINS {
        let at = (i + 1) * N;
        let end = advance(&chain_key, public_seed, &sk[at..at + N], i, 0, LAST);
        copy(&mut ends[at..at + N], &end);
        i += 1;
    }
    Some(compress(&ends))
}

/// Signs a 32-byte message hash. Never use a key for a second hash.
///
/// Takes the lowest counter that gives the right digit sum. About one in 168
/// does, so it is practically impossible that none of the first 2^32 works.
/// That returns None, and so does an input of the wrong length.
pub fn wotsc_sign(msg_hash: &[u8], sk: &[u8]) -> Option<Vec<u8>> {
    if msg_hash.len() != MSG_LEN || sk.len() != SK_LEN {
        return None;
    }
    let public_seed = &sk[0..N];
    let mut tries = 0u64;
    while tries < 0x100000000 {
        let mut counter = [0u8; N];
        counter[28] = (tries >> 24) as u8;
        counter[29] = (tries >> 16) as u8;
        counter[30] = (tries >> 8) as u8;
        counter[31] = tries as u8;
        match digits(public_seed, msg_hash, &counter) {
            Some(d) => {
                let chain_key = chain_key();
                let mut sig = vec![0u8; SIG_LEN];
                copy(&mut sig[0..N], public_seed);
                let mut i = 0;
                while i < CHAINS {
                    let at = (i + 1) * N;
                    let value = advance(&chain_key, public_seed, &sk[at..at + N], i, 0, d[i]);
                    copy(&mut sig[at..at + N], &value);
                    i += 1;
                }
                copy(&mut sig[SK_LEN..SIG_LEN], &counter);
                return Some(sig);
            }
            None => {
                tries += 1;
            }
        }
    }
    None
}

/// Verifies a signature of a 32-byte message hash. Any counter that gives the
/// right digit sum will do. The opcode fails the script for inputs of the
/// wrong length, where this returns false.
pub fn wotsc_verify(msg_hash: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    if msg_hash.len() != MSG_LEN || sig.len() != SIG_LEN || pk.len() != PK_LEN {
        return false;
    }
    let public_seed = &sig[0..N];
    let d = match digits(public_seed, msg_hash, &sig[SK_LEN..SIG_LEN]) {
        Some(d) => d,
        None => return false,
    };
    let chain_key = chain_key();
    let mut ends = [0u8; SK_LEN];
    copy(&mut ends[0..N], public_seed);
    let mut i = 0;
    while i < CHAINS {
        let at = (i + 1) * N;
        let end = advance(&chain_key, public_seed, &sig[at..at + N], i, d[i], LAST);
        copy(&mut ends[at..at + N], &end);
        i += 1;
    }
    let root = compress(&ends);
    let mut diff = 0u8;
    i = 0;
    while i < PK_LEN {
        diff |= root[i] ^ pk[i];
        i += 1;
    }
    diff == 0
}
