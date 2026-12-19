// Known-answer tests for Raccoon-G-44 against the implementation in
// libdogecoin. The file holds SHAKE256 digests of the keys and signatures,
// which are too large for it.

use katfile::{Record, Tally};

const Q: u64 = 562949953438721;
const PK_T: usize = 16;
const SIG_Z: usize = 32;
const SIG_H: usize = 32 + 9 * 256 * 7;

fn digest(v: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    sha3::shake256(v, &mut out);
    out
}

/// Whether the digest of v is what the record says.
fn matches(v: &[u8], r: &Record, key: &str) -> bool {
    katfile::equal(&digest(v), &r.hex(key))
}

/// v with one bit flipped.
fn flip(v: &[u8], from: usize, bit: usize) -> Vec<u8> {
    let mut out = v.to_vec();
    out[from + bit / 8] ^= 1 << (bit % 8) as u32;
    out
}

/// v with q added to the 7-byte number at `at`.
fn add_q(v: &[u8], at: usize) -> Vec<u8> {
    let mut out = v.to_vec();
    let mut carry = 0;
    let mut i = 0;
    while i < 7 {
        let x = out[at + i] as u64 + ((Q >> (8 * i) as u32) & 0xff) + carry;
        out[at + i] = x as u8;
        carry = x >> 8;
        i += 1;
    }
    out
}

/// A signature that satisfies the equation, next to the bound on its size.
fn check_size(r: &Record, i: usize, t: &mut Tally) {
    let (pk, _) = raccoong::keygen(&r.hex("seed")).expect("the seed has 32 bytes");
    let ok = raccoong::verify(&pk, &r.hex("msg"), &r.hex("whole_sig"));
    t.check("size of a signature", i, ok == (r.num("valid") == 1));
}

fn check_all(r: &Record, i: usize, t: &mut Tally) {
    let seed = r.hex("seed");
    let msg = r.hex("msg");
    let random = r.hex("random");
    let (pk, sk) = raccoong::keygen(&seed).expect("the seed has 32 bytes");
    t.check("keygen pk", i, matches(&pk, r, "pk"));
    t.check("keygen sk", i, matches(&sk, r, "sk"));
    let sig = raccoong::sign(&sk, &msg, &random).expect("the key is good");
    t.check("sign", i, matches(&sig, r, "sig"));
    t.check("verify", i, raccoong::verify(&pk, &msg, &sig));

    let chain_code = r.hex("chain_code");
    let index = r.num("index") as u32;
    let hard = index | 0x80000000;
    let (child_pk, child_sk) = raccoong::derive(&sk, &chain_code, index).expect("the key is good");
    t.check("child pk", i, matches(&child_pk, r, "child_pk"));
    t.check("child sk", i, matches(&child_sk, r, "child_sk"));
    match raccoong::derive_pk(&pk, &chain_code, index) {
        Some(p) => t.check("child pk from pk", i, katfile::equal(&p, &child_pk)),
        None => t.check("child pk refused", i, false),
    }
    let child_sig = raccoong::sign(&child_sk, &msg, &random).expect("the key is good");
    t.check("verify with child", i, raccoong::verify(&child_pk, &msg, &child_sig));
    t.check("other child", i, !raccoong::verify(&pk, &msg, &child_sig));
    let (hard_pk, hard_sk) = raccoong::derive(&sk, &chain_code, hard).expect("the key is good");
    t.check("hardened child pk", i, matches(&hard_pk, r, "child_hard_pk"));
    t.check("hardened child sk", i, matches(&hard_sk, r, "child_hard_sk"));
    t.check("hardened child from pk", i, raccoong::derive_pk(&pk, &chain_code, hard).is_none());

    // Damage that the reference refuses as well.
    let bad = flip(&sig, 0, r.num("bad_hash_bit"));
    t.check("damaged hash", i, !raccoong::verify(&pk, &msg, &bad));
    let bad = flip(&sig, SIG_Z, r.num("bad_z_bit"));
    t.check("damaged z", i, !raccoong::verify(&pk, &msg, &bad));
    let bad = flip(&sig, SIG_H, r.num("bad_h_bit"));
    t.check("damaged h", i, !raccoong::verify(&pk, &msg, &bad));
    let bad_pk = flip(&pk, 0, r.num("bad_pk_bit"));
    t.check("damaged pk", i, !raccoong::verify(&bad_pk, &msg, &sig));
    let at = r.num("unreduced");
    t.check("unreduced z", i, !raccoong::verify(&pk, &msg, &add_q(&sig, SIG_Z + 7 * at)));
    let mut bad = sig.clone();
    bad[SIG_H + 2 * at + 1] += 8;
    t.check("unreduced h", i, !raccoong::verify(&pk, &msg, &bad));
    let bad_pk = add_q(&pk, PK_T + 7 * at);
    t.check("unreduced pk", i, !raccoong::verify(&bad_pk, &msg, &sig));
    t.check("child of unreduced pk", i, raccoong::derive_pk(&bad_pk, &chain_code, index).is_none());
    let bad_sk = add_q(&sk, raccoong::PK_LEN + 7 * at);
    t.check("unreduced sk", i, raccoong::sign(&bad_sk, &msg, &random).is_none());
    t.check("child of unreduced sk", i, raccoong::derive(&bad_sk, &chain_code, index).is_none());

    let mut other = msg.clone();
    other.push(0);
    t.check("other message", i, !raccoong::verify(&pk, &other, &sig));

    // Wrong lengths.
    let mut long = sig.clone();
    long.push(0);
    t.check("short signature", i, !raccoong::verify(&pk, &msg, &sig[1..]));
    t.check("long signature", i, !raccoong::verify(&pk, &msg, &long));
    t.check("empty signature", i, !raccoong::verify(&pk, &msg, &[]));
    t.check("short pk", i, !raccoong::verify(&pk[1..], &msg, &sig));
    t.check("short seed", i, raccoong::keygen(&seed[1..]).is_none());
    t.check("short sk", i, raccoong::sign(&sk[1..], &msg, &random).is_none());
    t.check("short random bytes", i, raccoong::sign(&sk, &msg, &random[1..]).is_none());
    t.check("short chain code", i, raccoong::derive(&sk, &chain_code[1..], index).is_none());
    t.check("child of short sk", i, raccoong::derive(&sk[1..], &chain_code, index).is_none());
    t.check("child of short pk", i, raccoong::derive_pk(&pk[1..], &chain_code, index).is_none());
}

fn main() {
    let records = katfile::load_from_args();
    let mut t = Tally::new();
    let mut i = 0;
    while i < records.len() {
        let r = &records[i];
        if r.has("whole_sig") {
            check_size(r, i, &mut t);
        } else {
            check_all(r, i, &mut t);
        }
        i += 1;
    }
    t.finish("raccoong");
}
