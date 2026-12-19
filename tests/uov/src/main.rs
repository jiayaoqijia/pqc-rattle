// Known-answer tests for UOV against its reference implementation. The
// random bytes of each case come from its seed, as in NIST's generator. The
// file holds SHAKE256 digests of the keys, which are too large for it.

use katfile::{Record, Tally};
use nistrng::Drbg;
use uov::Params;

fn params(r: &Record) -> Params {
    if r.is("set", "uov-Ip") {
        uov::UOV_IP
    } else if r.is("set", "uov-Is") {
        uov::UOV_IS
    } else if r.is("set", "uov-III") {
        uov::UOV_III
    } else if r.is("set", "uov-V") {
        uov::UOV_V
    } else {
        panic!("unknown set")
    }
}

fn digest(v: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    sha3::shake256(v, &mut out);
    out
}

fn main() {
    let records = katfile::load_from_args();
    let mut t = Tally::new();
    let mut i = 0;
    while i < records.len() {
        let r = &records[i];
        let p = params(r);
        let msg = r.hex("msg");
        let sig = r.hex("sig");
        let mut rng = Drbg::new(&r.hex("seed"));
        let seed = rng.bytes(uov::SEED_LEN);
        let salt = rng.bytes(uov::SALT_LEN);

        let (pk, sk) = uov::keygen(&p, &seed).expect("the seed has 32 bytes");
        t.check("keygen pk", i, katfile::equal(&digest(&pk), &r.hex("pk")));
        t.check("keygen sk", i, katfile::equal(&digest(&sk), &r.hex("sk")));
        let expanded = uov::expand_pk(&p, &pk).expect("the key has its length");
        t.check("expanded pk", i, katfile::equal(&digest(&expanded), &r.hex("expanded_pk")));

        match uov::sign(&p, &sk, &msg, &salt) {
            Some(s) => t.check("sign", i, katfile::equal(&s, &sig)),
            None => t.check("sign refused", i, false),
        }
        match uov::sign(&p, &seed, &msg, &salt) {
            Some(s) => t.check("sign with the seed", i, katfile::equal(&s, &sig)),
            None => t.check("sign with the seed refused", i, false),
        }
        t.check("verify", i, uov::verify(&p, &pk, &msg, &sig));
        t.check("verify, expanded pk", i, uov::verify(&p, &expanded, &msg, &sig));

        let names = ["bad_vinegar", "bad_oil", "bad_salt"];
        let mut j = 0;
        while j < names.len() {
            let bad = r.hex(names[j]);
            t.check(names[j], i, !uov::verify(&p, &expanded, &msg, &bad));
            j += 1;
        }
        let mut badpk = pk.clone();
        let bit = r.num("bad_pk_bit");
        badpk[bit / 8] ^= 1 << (bit % 8) as u32;
        t.check("damaged pk", i, !uov::verify(&p, &badpk, &msg, &sig));
        let mut badmsg = msg.clone();
        badmsg[i % msg.len()] ^= 1 << (i % 8) as u32;
        t.check("damaged message", i, !uov::verify(&p, &expanded, &badmsg, &sig));

        // Wrong lengths.
        let mut long = sig.clone();
        long.push(0);
        t.check("short signature", i, !uov::verify(&p, &pk, &msg, &sig[1..]));
        t.check("long signature", i, !uov::verify(&p, &pk, &msg, &long));
        t.check("short pk", i, !uov::verify(&p, &pk[..pk.len() - 1], &msg, &sig));
        t.check("short expanded pk", i, !uov::verify(&p, &expanded[1..], &msg, &sig));
        t.check("short pk to expand", i, uov::expand_pk(&p, &pk[1..]).is_none());
        t.check("short sk", i, uov::sign(&p, &sk[1..], &msg, &salt).is_none());
        t.check("short salt", i, uov::sign(&p, &sk, &msg, &salt[1..]).is_none());
        t.check("short seed", i, uov::keygen(&p, &seed[1..]).is_none());
        i += 1;
    }
    t.finish("uov");
}
