// Known-answer tests for Falcon verification against the signed messages
// of the NIST test files, and damaged copies of them.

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

fn main() {
    let records = katfile::load_from_args();
    let mut t = Tally::new();
    let mut i = 0;
    while i < records.len() {
        let r = &records[i];
        let pk = r.hex("pk");
        let sm = r.hex("sm");
        let msg = r.hex("msg");
        match falcon::open(&pk, &sm) {
            Some((from, to)) => t.check("message", i, katfile::equal(&sm[from..to], &msg)),
            None => t.check("verify", i, false),
        }
        // One damaged byte in the nonce, the message, the signature and
        // the public key, and a signature cut short.
        let places = [5, 45, sm.len() - 200, sm.len() - 3];
        let mut k = 0;
        while k < 4 {
            let mut bad = copy(&sm);
            bad[places[k]] ^= 1 << (i % 8) as u32;
            t.check("damaged", i, falcon::open(&pk, &bad).is_none());
            k += 1;
        }
        let mut badpk = copy(&pk);
        badpk[100 + i] ^= 4;
        t.check("damaged key", i, falcon::open(&badpk, &sm).is_none());
        let mut short = copy(&sm[..sm.len() - 1]);
        t.check("cut short", i, falcon::open(&pk, &short).is_none());
        // The same with the length field adjusted to match.
        let len = (((short[0] as usize) << 8) | (short[1] as usize)) - 1;
        short[0] = (len >> 8) as u8;
        short[1] = len as u8;
        t.check("cut short, length fixed", i, falcon::open(&pk, &short).is_none());
        i += 1;
    }
    t.finish("falcon");
}
