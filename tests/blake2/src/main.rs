// Known-answer tests for BLAKE2b and BLAKE2s: the official vectors, and cases
// with short outputs, keys, salts and personalizations from Python's hashlib.

use katfile::Record;
use katfile::Tally;

// The digest of `msg`, with zeros after its `out_len` bytes, or None if the
// parameters are refused. The message goes in by pieces of `step` bytes.
fn digest(
    r: &Record,
    out_len: usize,
    key: &[u8],
    salt: &[u8],
    person: &[u8],
    msg: &[u8],
    step: usize,
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    if r.is("alg", "blake2b") {
        let mut c = match blake2::Blake2b::with(out_len, key, salt, person) {
            Some(c) => c,
            None => return None,
        };
        while i < msg.len() {
            let mut end = i + step;
            if end > msg.len() {
                end = msg.len();
            }
            c.update(&msg[i..end]);
            i = end;
        }
        let d = c.finalize();
        i = 0;
        while i < 64 {
            out.push(d[i]);
            i += 1;
        }
    } else {
        let mut c = match blake2::Blake2s::with(out_len, key, salt, person) {
            Some(c) => c,
            None => return None,
        };
        while i < msg.len() {
            let mut end = i + step;
            if end > msg.len() {
                end = msg.len();
            }
            c.update(&msg[i..end]);
            i = end;
        }
        let d = c.finalize();
        i = 0;
        while i < 32 {
            out.push(d[i]);
            i += 1;
        }
    }
    Some(out)
}

fn same(got: &Option<Vec<u8>>, want: &[u8]) -> bool {
    match got {
        Some(d) => {
            let mut i = want.len();
            while i < d.len() {
                if d[i] != 0 {
                    return false;
                }
                i += 1;
            }
            d.len() >= want.len() && katfile::equal(&d[0..want.len()], want)
        }
        None => false,
    }
}

fn counting(len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < len {
        out.push(i as u8);
        i += 1;
    }
    out
}

fn main() {
    let records = katfile::load_from_args();
    let mut t = Tally::new();
    let mut i = 0;
    while i < records.len() {
        let r = &records[i];
        if r.is("op", "kat") {
            let msg = counting(r.num("len"));
            let key = counting(r.num("klen"));
            let md = r.hex("md");
            t.check("official", i, same(&digest(r, md.len(), &key, &[], &[], &msg, 1000), &md));
            if key.len() == 0 {
                let ok = if r.is("alg", "blake2b") {
                    katfile::equal(&blake2::blake2b(&msg), &md)
                } else {
                    katfile::equal(&blake2::blake2s(&msg), &md)
                };
                t.check("official, one call", i, ok);
            }
        } else if r.is("op", "hash") {
            let md = r.hex("md");
            let (key, salt, person) = (r.hex("key"), r.hex("salt"), r.hex("person"));
            let msg = r.hex("msg");
            let n = r.num("out");
            t.check("hashlib", i, same(&digest(r, n, &key, &salt, &person, &msg, 5000), &md));
            t.check("hashlib, in pieces", i, same(&digest(r, n, &key, &salt, &person, &msg, 13), &md));
        } else if r.is("op", "refused") {
            let (key, salt, person) = (r.hex("key"), r.hex("salt"), r.hex("person"));
            let got = digest(r, r.num("out"), &key, &salt, &person, &[], 1);
            t.check("refused", i, got.is_none());
        } else {
            t.check("unknown op", i, false);
        }
        i += 1;
    }
    t.finish("blake2");
}
