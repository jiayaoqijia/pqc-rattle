// Known-answer tests for LMS and HSS against the NIST ACVP vectors and the
// test cases of RFC 8554 Appendix F and RFC 9858 Appendix A, plus sign and
// verify round trips for the parameter sets those do not reach.

use katfile::Record;
use katfile::Tally;

const LMS_KEYS: [&str; 8] = ["lms0", "lms1", "lms2", "lms3", "lms4", "lms5", "lms6", "lms7"];
const OTS_KEYS: [&str; 8] = ["ots0", "ots1", "ots2", "ots3", "ots4", "ots5", "ots6", "ots7"];
const SEED_KEYS: [&str; 8] = ["seed0", "seed1", "seed2", "seed3", "seed4", "seed5", "seed6", "seed7"];
const ID_KEYS: [&str; 8] = ["id0", "id1", "id2", "id3", "id4", "id5", "id6", "id7"];
const Q_KEYS: [&str; 8] = ["q0", "q1", "q2", "q3", "q4", "q5", "q6", "q7"];

fn lms_set(r: &Record, key: &str) -> lms::Lms {
    match lms::lms_params(r.num(key) as u32) {
        Some(l) => l,
        None => panic!("unknown LMS type in vector file"),
    }
}

fn ots_set(r: &Record, key: &str) -> lms::Ots {
    match lms::ots_params(r.num(key) as u32) {
        Some(o) => o,
        None => panic!("unknown LM-OTS type in vector file"),
    }
}

fn verify(hss: bool, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if hss {
        lms::hss_verify(pk, msg, sig)
    } else {
        lms::lms_verify(pk, msg, sig)
    }
}

// A good signature must stop verifying when it is cut short, extended or
// has a bit flipped, and a cut public key or changed message must fail too.
fn damaged_all_fail(hss: bool, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let mut ok = true;
    let mut len = 0;
    while len < sig.len() {
        if verify(hss, pk, msg, &sig[0..len]) {
            ok = false;
        }
        len += if len < 80 { 1 } else { 53 };
    }
    len = 0;
    while len < pk.len() {
        if verify(hss, &pk[0..len], msg, sig) {
            ok = false;
        }
        len += 1;
    }
    let mut copy = vec![0u8; sig.len() + 1];
    let mut i = 0;
    while i < sig.len() {
        copy[i] = sig[i];
        i += 1;
    }
    if verify(hss, pk, msg, &copy) {
        ok = false;
    }
    let mut at = 0;
    while at < sig.len() {
        copy[at] ^= 0x10;
        if verify(hss, pk, msg, &copy[0..sig.len()]) {
            ok = false;
        }
        copy[at] ^= 0x10;
        at += if at < 16 { 1 } else { 199 };
    }
    let mut other = vec![0u8; msg.len() + 1];
    i = 0;
    while i < msg.len() {
        other[i] = msg[i];
        i += 1;
    }
    if verify(hss, pk, &other, sig) {
        ok = false;
    }
    ok
}

fn check_verify(t: &mut Tally, r: &Record, tc: usize, hss: bool) {
    let pk = r.hex("pub");
    let msg = r.hex("msg");
    let sig = r.hex("sig");
    let pass = r.num("pass") == 1;
    t.check("verify", tc, verify(hss, &pk, &msg, &sig) == pass);
    if pass {
        t.check("verify damaged", tc, damaged_all_fail(hss, &pk, &msg, &sig));
    }
}

fn check_lms_keygen(t: &mut Tally, r: &Record, tc: usize) {
    let l = lms_set(r, "lms");
    let o = ots_set(r, "ots");
    match lms::lms_keygen(&l, &o, &r.hex("id"), &r.hex("seed")) {
        Some(pk) => t.check("keygen pub", tc, katfile::equal(&pk, &r.hex("pub"))),
        None => t.check("keygen refused", tc, false),
    }
}

fn check_lms_sign(t: &mut Tally, r: &Record, tc: usize) {
    let l = lms_set(r, "lms");
    let o = ots_set(r, "ots");
    let q = r.num("q") as u32;
    match lms::lms_sign(&l, &o, &r.hex("id"), &r.hex("seed"), q, &r.hex("msg")) {
        Some((sig, next)) => {
            t.check("sign sig", tc, katfile::equal(&sig, &r.hex("sig")));
            t.check("sign next q", tc, next == q + 1);
        }
        None => t.check("sign refused", tc, false),
    }
}

fn check_hss_sign_keys(t: &mut Tally, r: &Record, tc: usize) {
    let levels = r.num("levels");
    let mut sets = Vec::new();
    let mut otss = Vec::new();
    let mut seeds = Vec::new();
    let mut ids = Vec::new();
    let mut qs = Vec::new();
    let mut i = 0;
    while i < levels {
        sets.push(lms_set(r, LMS_KEYS[i]));
        otss.push(ots_set(r, OTS_KEYS[i]));
        let s = r.hex(SEED_KEYS[i]);
        let d = r.hex(ID_KEYS[i]);
        let mut seed = [0u8; 32];
        let mut id = [0u8; 16];
        let mut k = 0;
        while k < s.len() {
            seed[k] = s[k];
            k += 1;
        }
        k = 0;
        while k < 16 {
            id[k] = d[k];
            k += 1;
        }
        seeds.push(seed);
        ids.push(id);
        qs.push(r.num(Q_KEYS[i]) as u32);
        i += 1;
    }
    let top = r.hex(SEED_KEYS[0]);
    match lms::hss_keygen(&sets, &otss, &ids[0], &top) {
        Some(pk) => t.check("hss keygen pub", tc, katfile::equal(&pk, &r.hex("pub"))),
        None => t.check("hss keygen refused", tc, false),
    }
    match lms::hss_sign_keys(&sets, &otss, &seeds, &ids, &qs, &r.hex("msg")) {
        Some(sig) => t.check("hss sign sig", tc, katfile::equal(&sig, &r.hex("sig"))),
        None => t.check("hss sign refused", tc, false),
    }
}

// Key generation, signing and verification must agree with each other and
// with the key and signature that tools/acvp_lms.py computed.
fn check_lms_roundtrip(t: &mut Tally, r: &Record, tc: usize) {
    let l = lms_set(r, "lms");
    let o = ots_set(r, "ots");
    let id = r.hex("id");
    let seed = r.hex("seed");
    let msg = r.hex("msg");
    let q = r.num("q") as u32;
    let pk = match lms::lms_keygen(&l, &o, &id, &seed) {
        Some(pk) => pk,
        None => Vec::new(),
    };
    t.check("roundtrip keygen", tc, katfile::equal(&pk, &r.hex("pub")));
    match lms::lms_sign(&l, &o, &id, &seed, q, &msg) {
        Some((sig, next)) => {
            t.check("roundtrip sig", tc, katfile::equal(&sig, &r.hex("sig")));
            t.check("roundtrip length", tc, sig.len() == l.sig_len(&o) && next == q + 1);
            t.check("roundtrip verify", tc, lms::lms_verify(&pk, &msg, &sig));
            t.check("roundtrip damaged", tc, damaged_all_fail(false, &pk, &msg, &sig));
        }
        None => t.check("roundtrip sign refused", tc, false),
    }
    // Past the last leaf there is nothing to sign with.
    let spent = match lms::lms_sign(&l, &o, &id, &seed, l.leaves(), &msg) {
        Some(_) => false,
        None => true,
    };
    t.check("roundtrip spent", tc, spent);
}

fn check_hss_roundtrip(t: &mut Tally, r: &Record, tc: usize) {
    let levels = r.num("levels");
    let mut sets = Vec::new();
    let mut otss = Vec::new();
    let mut state = lms::hss_first_state();
    let mut i = 0;
    while i < levels {
        sets.push(lms_set(r, LMS_KEYS[i]));
        otss.push(ots_set(r, OTS_KEYS[i]));
        state[i] = r.num(Q_KEYS[i]) as u32;
        i += 1;
    }
    let id = r.hex("id");
    let seed = r.hex("seed");
    let msg = r.hex("msg");
    let pk = match lms::hss_keygen(&sets, &otss, &id, &seed) {
        Some(pk) => pk,
        None => Vec::new(),
    };
    t.check("hss roundtrip keygen", tc, pk.len() == 4 + sets[0].pub_len());
    // Sign `count` times in a row. The last one is expected to be refused
    // when the record says the key runs out.
    let count = r.num("count");
    let runs_out = r.num("runs_out") == 1;
    let mut n = 0;
    while n < count {
        let expect_refusal = runs_out && n + 1 == count;
        match lms::hss_sign(&sets, &otss, &id, &seed, &state, &msg) {
            Some((sig, next)) => {
                t.check("hss roundtrip verify", tc, !expect_refusal && lms::hss_verify(&pk, &msg, &sig));
                if n == 0 {
                    t.check("hss roundtrip damaged", tc, damaged_all_fail(true, &pk, &msg, &sig));
                }
                // The state must move forward by exactly one signature.
                let mut moved = true;
                let mut carry = true;
                i = levels;
                while i > 0 {
                    i -= 1;
                    let mut want = state[i];
                    if carry {
                        want += 1;
                        carry = i > 0 && want == sets[i].leaves();
                        if carry {
                            want = 0;
                        }
                    }
                    if next[i] != want {
                        moved = false;
                    }
                }
                t.check("hss roundtrip state", tc, moved);
                state = next;
            }
            None => t.check("hss roundtrip refused", tc, expect_refusal),
        }
        n += 1;
    }
}

fn main() {
    let records = katfile::load_from_args();
    let mut t = Tally::new();
    let mut i = 0;
    while i < records.len() {
        let r = &records[i];
        let tc = r.num("tc");
        if r.is("op", "lms_verify") {
            check_verify(&mut t, r, tc, false);
        } else if r.is("op", "hss_verify") {
            check_verify(&mut t, r, tc, true);
        } else if r.is("op", "lms_keygen") {
            check_lms_keygen(&mut t, r, tc);
        } else if r.is("op", "lms_sign") {
            check_lms_sign(&mut t, r, tc);
        } else if r.is("op", "hss_sign_keys") {
            check_hss_sign_keys(&mut t, r, tc);
        } else if r.is("op", "lms_roundtrip") {
            check_lms_roundtrip(&mut t, r, tc);
        } else if r.is("op", "hss_roundtrip") {
            check_hss_roundtrip(&mut t, r, tc);
        } else {
            t.check("unknown op", tc, false);
        }
        i += 1;
    }
    t.finish("lms");
}
