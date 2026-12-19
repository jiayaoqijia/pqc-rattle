// Known-answer tests for SHRINCS against its Python reference.

use katfile::Record;
use katfile::Tally;

fn copy(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < v.len() {
        out.push(v[i]);
        i += 1;
    }
    out
}

fn keygen(t: &mut Tally, i: usize, r: &Record) {
    let seed = r.hex("seed");
    let shape = r.num("shape") as u8;
    let depth = r.num("depth") as u8;
    match shrincs::shrincs_keygen(&seed, shape, depth) {
        Some((sk, pk)) => {
            if !r.has("sk") {
                t.check("keygen of a bad structure", i, false);
                return;
            }
            t.check("keygen sk", i, katfile::equal(&sk, &r.hex("sk")));
            t.check("keygen pk", i, katfile::equal(&pk, &r.hex("pk")));
            t.check("check key", i, shrincs::shrincs_check_seckey(&sk));
            // Damage a root. Another structure could make a tree that takes
            // hours.
            let mut bad = copy(&sk);
            let at = if i % 2 == 0 { 48 } else { 66 };
            bad[at + i / 2 % 16] ^= 1;
            t.check("check damaged key", i, !shrincs::shrincs_check_seckey(&bad));
        }
        None => t.check("keygen", i, !r.has("sk")),
    }
}

// The same signature and next counter have to come out, and the signature has
// to verify, but not with any of the listed damage. Each entry of `bad` is a
// position (two bytes) and what to flip there (one byte).
fn sign(t: &mut Tally, i: usize, r: &Record) {
    let sk = r.hex("sk");
    let msg = r.hex("msg");
    let ctx = r.hex("ctx");
    let counter = if r.has("counter") { Some(r.num("counter") as u64) } else { None };
    let rand = if r.has("rand") { r.hex("rand") } else { Vec::new() };
    let opt_rand: Option<&[u8]> = if r.has("rand") { Some(&rand) } else { None };
    let (sig, next) = match shrincs::shrincs_sign(&msg, &ctx, &sk, counter, opt_rand) {
        Some(s) => s,
        None => {
            t.check("sign", i, !r.has("sig"));
            return;
        }
    };
    if !r.has("sig") {
        t.check("sign with bad input", i, false);
        return;
    }
    t.check("sign", i, katfile::equal(&sig, &r.hex("sig")));
    let next_ok = match next {
        Some(n) => r.has("next") && n == r.num("next") as u64,
        None => !r.has("next"),
    };
    t.check("next counter", i, next_ok);
    if sig[0] == 255 {
        t.check("signature length", i, sig.len() == shrincs::SL_SIG_LEN);
    } else {
        t.check("signature length", i, sig.len() == shrincs::sf_sig_len(255 - sig[0]));
    }
    let pk = match shrincs::shrincs_pubkey_from_seckey(&sk) {
        Some(p) => p,
        None => {
            t.check("public key", i, false);
            return;
        }
    };
    t.check("verify", i, shrincs::shrincs_verify(&msg, &sig, &ctx, &pk));
    let bad = r.hex("bad");
    let mut k = 0;
    while k + 3 <= bad.len() {
        let mut other = copy(&sig);
        other[bad[k] as usize * 256 + bad[k + 1] as usize] ^= bad[k + 2];
        t.check("verify damaged", i, !shrincs::shrincs_verify(&msg, &other, &ctx, &pk));
        k += 3;
    }
    let mut long = copy(&sig);
    long.push(0);
    t.check("verify a longer one", i, !shrincs::shrincs_verify(&msg, &long, &ctx, &pk));
    t.check("verify a shorter one", i, !shrincs::shrincs_verify(&msg, &sig[0..sig.len() - 1], &ctx, &pk));
}

fn main() {
    let records = katfile::load_from_args();
    let mut t = Tally::new();
    let mut i = 0;
    while i < records.len() {
        let r = &records[i];
        if r.is("op", "keygen") {
            keygen(&mut t, i, r);
        } else if r.is("op", "sign") {
            sign(&mut t, i, r);
        } else if r.is("op", "verify") {
            let ok = shrincs::shrincs_verify(&r.hex("msg"), &r.hex("sig"), &r.hex("ctx"), &r.hex("pk"));
            t.check("verify", i, ok == (r.num("pass") == 1));
        } else {
            t.check("unknown op", i, false);
        }
        i += 1;
    }
    t.finish("shrincs");
}
