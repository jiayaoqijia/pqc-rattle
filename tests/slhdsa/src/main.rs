// Known-answer tests for SLH-DSA against the NIST ACVP vectors, and for the
// BLAKE2s sets against starknet.js.

use katfile::Record;
use katfile::Tally;

fn params(r: &Record) -> Option<slhdsa::Params> {
    if r.is("set", "SLH-DSA-SHA2-128s") {
        Some(slhdsa::SLH_DSA_SHA2_128S)
    } else if r.is("set", "SLH-DSA-SHAKE-128s") {
        Some(slhdsa::SLH_DSA_SHAKE_128S)
    } else if r.is("set", "SLH-DSA-SHA2-128f") {
        Some(slhdsa::SLH_DSA_SHA2_128F)
    } else if r.is("set", "SLH-DSA-SHAKE-128f") {
        Some(slhdsa::SLH_DSA_SHAKE_128F)
    } else if r.is("set", "SLH-DSA-SHA2-192s") {
        Some(slhdsa::SLH_DSA_SHA2_192S)
    } else if r.is("set", "SLH-DSA-SHAKE-192s") {
        Some(slhdsa::SLH_DSA_SHAKE_192S)
    } else if r.is("set", "SLH-DSA-SHA2-192f") {
        Some(slhdsa::SLH_DSA_SHA2_192F)
    } else if r.is("set", "SLH-DSA-SHAKE-192f") {
        Some(slhdsa::SLH_DSA_SHAKE_192F)
    } else if r.is("set", "SLH-DSA-SHA2-256s") {
        Some(slhdsa::SLH_DSA_SHA2_256S)
    } else if r.is("set", "SLH-DSA-SHAKE-256s") {
        Some(slhdsa::SLH_DSA_SHAKE_256S)
    } else if r.is("set", "SLH-DSA-SHA2-256f") {
        Some(slhdsa::SLH_DSA_SHA2_256F)
    } else if r.is("set", "SLH-DSA-SHAKE-256f") {
        Some(slhdsa::SLH_DSA_SHAKE_256F)
    } else if r.is("set", "SLH-DSA-BLAKE2s-128s") {
        Some(slhdsa::SLH_DSA_BLAKE2S_128S)
    } else if r.is("set", "SLH-BLAKE2s-128s") {
        Some(slhdsa::SLH_DSA_BLAKE2S_TAGGED_128S)
    } else {
        None
    }
}

// The pre-hash function of a record, or 0 if it is not one we know.
fn prehash(r: &Record) -> u32 {
    if r.is("hash", "SHA2-256") {
        slhdsa::PH_SHA2_256
    } else if r.is("hash", "SHA2-512") {
        slhdsa::PH_SHA2_512
    } else if r.is("hash", "SHA3-256") {
        slhdsa::PH_SHA3_256
    } else if r.is("hash", "SHA3-512") {
        slhdsa::PH_SHA3_512
    } else if r.is("hash", "SHAKE-128") {
        slhdsa::PH_SHAKE128
    } else if r.is("hash", "SHAKE-256") {
        slhdsa::PH_SHAKE256
    } else {
        0
    }
}

fn sign(p: &slhdsa::Params, r: &Record, addrnd: Option<&[u8]>) -> Option<Vec<u8>> {
    let sk = r.hex("sk");
    let msg = r.hex("msg");
    if r.is("iface", "internal") {
        slhdsa::slh_sign_internal(p, &msg, &sk, addrnd)
    } else if r.is("iface", "pure") {
        slhdsa::slh_sign(p, &msg, &r.hex("ctx"), &sk, addrnd)
    } else if r.is("iface", "prehash") {
        slhdsa::hash_slh_sign(p, &msg, &r.hex("ctx"), prehash(r), &sk, addrnd)
    } else {
        None
    }
}

fn verify(p: &slhdsa::Params, r: &Record, sig: &[u8]) -> bool {
    let pk = r.hex("pk");
    let msg = r.hex("msg");
    if r.is("iface", "internal") {
        slhdsa::slh_verify_internal(p, &msg, sig, &pk)
    } else if r.is("iface", "pure") {
        slhdsa::slh_verify(p, &msg, sig, &r.hex("ctx"), &pk)
    } else if r.is("iface", "prehash") {
        slhdsa::hash_slh_verify(p, &msg, sig, &r.hex("ctx"), prehash(r), &pk)
    } else {
        panic!("unknown interface")
    }
}

fn main() {
    let records = katfile::load_from_args();
    let mut t = Tally::new();
    let mut i = 0;
    while i < records.len() {
        let r = &records[i];
        let tc = r.num("tc");
        match params(r) {
            None => t.check("unknown set", tc, false),
            Some(p) => {
                if r.is("op", "keygen") {
                    match slhdsa::slh_keygen_internal(
                        &p,
                        &r.hex("skseed"),
                        &r.hex("skprf"),
                        &r.hex("pkseed"),
                    ) {
                        Some((sk, pk)) => {
                            t.check("keygen sk", tc, katfile::equal(&sk, &r.hex("sk")));
                            t.check("keygen pk", tc, katfile::equal(&pk, &r.hex("pk")));
                        }
                        None => t.check("keygen refused", tc, false),
                    }
                } else if r.is("op", "sign") {
                    let sig = if r.has("rnd") {
                        let rnd = r.hex("rnd");
                        sign(&p, r, Some(&rnd))
                    } else {
                        sign(&p, r, None)
                    };
                    match sig {
                        Some(s) => t.check("sign sig", tc, katfile::equal(&s, &r.hex("sig"))),
                        None => t.check("sign refused", tc, false),
                    }
                } else if r.is("op", "verify") {
                    let sig = katfile::hex_like(&records, r, "sig");
                    t.check("verify", tc, verify(&p, r, &sig) == (r.num("pass") == 1));
                } else {
                    t.check("unknown op", tc, false);
                }
            }
        }
        i += 1;
    }
    t.finish("slhdsa");
}
