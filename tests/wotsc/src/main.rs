// Known-answer tests for Kaspa's WOTS+C against the code of its pull request,
// and for BLAKE3 against its official vectors.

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

// The bytes 0 to 250, over and over.
fn hashes(t: &mut Tally, i: usize, r: &Record) {
    let len = r.num("len");
    let mut data = Vec::new();
    let mut k = 0;
    while k < len {
        data.push((k % 251) as u8);
        k += 1;
    }
    let mut key = [0u8; 32];
    let text = r.hex("key");
    k = 0;
    while k < 32 {
        key[k] = text[k];
        k += 1;
    }
    t.check("blake3 hash", i, katfile::equal(&blake3::hash(&data), &r.hex("hash")));
    t.check("blake3 keyed hash", i, katfile::equal(&blake3::keyed_hash(&key, &data), &r.hex("keyed")));
    let context = r.hex("context");
    t.check("blake3 derive key", i, katfile::equal(&blake3::derive_key(&context, &data), &r.hex("derived")));
}

// The same public key and signature have to come out, and the signature has to
// verify, but not with any of the listed damage. Each entry of `bad` is a
// position (two bytes) and what to flip there (one byte).
fn sign(t: &mut Tally, i: usize, r: &Record) {
    let sk = r.hex("sk");
    let msg = r.hex("msg");
    let want = r.hex("sig");
    let pk = r.hex("pk");
    match wotsc::wotsc_pubkey(&sk) {
        Some(k) => t.check("public key", i, katfile::equal(&k, &pk)),
        None => t.check("public key", i, false),
    }
    match wotsc::wotsc_sign(&msg, &sk) {
        Some(sig) => t.check("sign", i, katfile::equal(&sig, &want)),
        None => t.check("sign", i, false),
    }
    t.check("verify", i, wotsc::wotsc_verify(&msg, &want, &pk));
    let bad = r.hex("bad");
    let mut k = 0;
    while k + 3 <= bad.len() {
        let mut other = copy(&want);
        other[bad[k] as usize * 256 + bad[k + 1] as usize] ^= bad[k + 2];
        t.check("verify damaged", i, !wotsc::wotsc_verify(&msg, &other, &pk));
        k += 3;
    }
    let short = wotsc::SK_LEN - 1;
    t.check("short key", i, wotsc::wotsc_pubkey(&sk[0..short]).is_none());
    t.check("sign with a short key", i, wotsc::wotsc_sign(&msg, &sk[0..short]).is_none());
    t.check("sign a short hash", i, wotsc::wotsc_sign(&msg[0..31], &sk).is_none());
}

fn main() {
    let records = katfile::load_from_args();
    let mut t = Tally::new();
    let mut i = 0;
    while i < records.len() {
        let r = &records[i];
        if r.is("op", "blake3") {
            hashes(&mut t, i, r);
        } else if r.is("op", "sign") {
            sign(&mut t, i, r);
        } else if r.is("op", "verify") {
            let ok = wotsc::wotsc_verify(&r.hex("msg"), &r.hex("sig"), &r.hex("pk"));
            t.check("verify", i, ok == (r.num("pass") == 1));
        } else {
            t.check("unknown op", i, false);
        }
        i += 1;
    }
    t.finish("wotsc");
}
