// Known-answer tests for the key exchanges that pair a KEM with X25519.

use hybrid::Params;
use katfile::{Record, Tally};

fn params(r: &Record) -> Params {
    if r.is("set", "X25519MLKEM768") {
        hybrid::X25519MLKEM768
    } else if r.is("set", "X25519MLKEM1024") {
        hybrid::X25519MLKEM1024
    } else if r.is("set", "mlkem768x25519-sha256") {
        hybrid::MLKEM768X25519_SHA256
    } else if r.is("set", "sntrup761x25519-sha512") {
        hybrid::SNTRUP761X25519_SHA512
    } else {
        panic!("unknown set")
    }
}

fn to32(v: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = v[i];
        i += 1;
    }
    out
}

/// `v` with its last 32 bytes, the X25519 key, set to zero.
fn zero_point(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < v.len() {
        out.push(if i + 32 < v.len() { v[i] } else { 0 });
        i += 1;
    }
    out
}

/// The KEM's key pair, from a seed or as recorded.
fn kem_keys(r: &Record) -> (Vec<u8>, Vec<u8>) {
    if r.has("d") {
        let p = if r.is("set", "X25519MLKEM1024") { mlkem::MLKEM1024 } else { mlkem::MLKEM768 };
        mlkem::keygen(&p, &to32(&r.hex("d")), &to32(&r.hex("z")))
    } else {
        (r.hex("kem_pk"), r.hex("kem_sk"))
    }
}

fn exchange(t: &mut Tally, i: usize, r: &Record) {
    let p = params(r);
    let client = r.hex("client");
    let server = r.hex("server");
    let secret = r.hex("secret");
    t.check("lengths", i, client.len() == p.client_len() && server.len() == p.server_len());
    if r.has("rand") {
        let rand = r.hex("rand");
        match hybrid::respond(&p, &client, &rand) {
            Some((share, s)) => {
                t.check("server share", i, katfile::equal(&share, &server));
                t.check("server secret", i, katfile::equal(&s, &secret));
            }
            None => t.check("respond refused", i, false),
        }
        t.check("small order client", i, hybrid::respond(&p, &zero_point(&client), &rand).is_none());
        t.check("short client", i, hybrid::respond(&p, &client[1..], &rand).is_none());
        t.check("short randomness", i, hybrid::respond(&p, &client, &rand[1..]).is_none());
    }
    if r.has("x_secret") {
        let x = to32(&r.hex("x_secret"));
        let (pk, sk) = kem_keys(r);
        match hybrid::client_share(&p, &pk, &x) {
            Some(share) => t.check("client share", i, katfile::equal(&share, &client)),
            None => t.check("client refused", i, false),
        }
        match hybrid::finish(&p, &sk, &x, &server) {
            Some(s) => t.check("client secret", i, katfile::equal(&s, &secret)),
            None => t.check("finish refused", i, false),
        }
        t.check("small order server", i, hybrid::finish(&p, &sk, &x, &zero_point(&server)).is_none());
        t.check("short server", i, hybrid::finish(&p, &sk, &x, &server[1..]).is_none());
        let mut bad = r.hex("server");
        bad[i] ^= 1;
        match hybrid::finish(&p, &sk, &x, &bad) {
            Some(s) => t.check("damaged server", i, !katfile::equal(&s, &secret)),
            None => t.check("damaged server refused", i, false),
        }
    }
}

fn xwing(t: &mut Tally, i: usize, r: &Record) {
    let sk = to32(&r.hex("sk"));
    let pk = r.hex("pk");
    let mut ct = r.hex("ct");
    let ss = r.hex("ss");
    t.check("xwing pk", i, katfile::equal(&hybrid::xwing::public_key(&sk), &pk));
    match hybrid::xwing::encaps(&pk, &r.hex("eseed")) {
        Some((c, k)) => {
            t.check("xwing ct", i, katfile::equal(&c, &ct));
            t.check("xwing ss", i, katfile::equal(&k, &ss));
        }
        None => t.check("xwing encaps refused", i, false),
    }
    match hybrid::xwing::decaps(&sk, &ct) {
        Some(k) => t.check("xwing decaps", i, katfile::equal(&k, &ss)),
        None => t.check("xwing decaps refused", i, false),
    }
    t.check("xwing short ct", i, hybrid::xwing::decaps(&sk, &ct[1..]).is_none());
    t.check("xwing short pk", i, hybrid::xwing::encaps(&pk[1..], &r.hex("eseed")).is_none());
    ct[1100] ^= 1;
    match hybrid::xwing::decaps(&sk, &ct) {
        Some(k) => t.check("xwing damaged", i, !katfile::equal(&k, &ss)),
        None => t.check("xwing damaged refused", i, false),
    }
}

fn main() {
    let records = katfile::load_from_args();
    let mut t = Tally::new();
    let mut i = 0;
    while i < records.len() {
        let r = &records[i];
        if r.is("op", "xwing") {
            xwing(&mut t, i, r);
        } else {
            exchange(&mut t, i, r);
        }
        i += 1;
    }
    t.finish("hybrid");
}
