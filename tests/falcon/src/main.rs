// Known-answer tests for Falcon against the round 3 test files: key pairs,
// signatures and verification, and damaged copies that must be refused. The
// random bytes of each case come from its seed, as in NIST's generator.

use katfile::Tally;
use nistrng::Drbg;

fn copy(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < v.len() {
        out.push(v[i]);
        i += 1;
    }
    out
}

fn append(a: &mut Vec<u8>, b: &[u8]) {
    let mut i = 0;
    while i < b.len() {
        a.push(b[i]);
        i += 1;
    }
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
        let sk = r.hex("sk");
        let n = if pk[0] == 9 { 512 } else { 1024 };
        let mut rng = Drbg::new(&r.hex("seed"));
        match falcon::keygen(n, &rng.bytes(falcon::SEED_LEN)) {
            Some((pk2, sk2)) => {
                t.check("keygen pk", i, katfile::equal(&pk, &pk2));
                t.check("keygen sk", i, katfile::equal(&sk, &sk2));
            }
            None => t.check("keygen refused", i, false),
        }
        let nonce = rng.bytes(falcon::NONCE_LEN);
        let seed = rng.bytes(falcon::SEED_LEN);
        match falcon::sign(&sk, &msg, &nonce, &seed) {
            Some(sig) => {
                let mut sm2 = vec![(sig.len() >> 8) as u8, sig.len() as u8];
                append(&mut sm2, &nonce);
                append(&mut sm2, &msg);
                append(&mut sm2, &sig);
                t.check("sign", i, katfile::equal(&sm, &sm2));
            }
            None => t.check("sign refused", i, false),
        }
        // The first coefficient of f is off by one or so, so that no short G
        // goes with it.
        let mut badsk = copy(&sk);
        badsk[1] ^= 4;
        t.check("damaged sk", i, falcon::sign(&badsk, &msg, &nonce, &seed).is_none());
        // All coefficients are -1, also those of G, but f G - g F is 0.
        let mut flat = vec![0xffu8; sk.len()];
        flat[0] = sk[0];
        t.check("sk of no lattice", i, falcon::sign(&flat, &msg, &nonce, &seed).is_none());
        t.check("short sk", i, falcon::sign(&sk[1..], &msg, &nonce, &seed).is_none());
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
        // A zero byte at the end, which the length field includes.
        let mut long = copy(&sm);
        long.push(0);
        long[0] = ((len + 2) >> 8) as u8;
        long[1] = (len + 2) as u8;
        t.check("zero byte added", i, falcon::open(&pk, &long).is_none());
        i += 1;
    }
    t.finish("falcon");
}
