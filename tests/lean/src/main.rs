// Known-answer tests for leanSPHINCS and leanXMSS against the Python
// references of their specifications.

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

fn verify(stateless: bool, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if stateless {
        lean::sphincs::verify(pk, msg, sig)
    } else {
        lean::xmss::verify(pk, msg, sig)
    }
}

/// Makes the key and the signature again: the public key, then the signature.
fn make(stateless: bool, r: &katfile::Record) -> Option<(Vec<u8>, Vec<u8>)> {
    let seed = r.hex("seed");
    let msg = r.hex("msg");
    if stateless {
        let key = lean::sphincs::keygen(&seed, lean::sphincs::STANDARD)?;
        let sig = lean::sphincs::sign(&key, &msg)?;
        Some((lean::sphincs::public_key(&key), sig))
    } else {
        let key = lean::xmss::keygen(&seed, r.num("first") as u32, r.num("last") as u32)?;
        let sig = lean::xmss::sign(&key, r.num("leaf") as u32, &msg)?;
        Some((lean::xmss::public_key(&key), sig))
    }
}

fn main() {
    let records = katfile::load_from_args();
    let mut t = Tally::new();
    let mut i = 0;
    while i < records.len() {
        let r = &records[i];
        let stateless = r.is("op", "sphincs");
        let pk = r.hex("pk");
        let msg = r.hex("msg");
        let sig = r.hex("sig");
        match make(stateless, r) {
            Some((pk2, sig2)) => {
                t.check("public key", i, katfile::equal(&pk, &pk2));
                t.check("signature", i, katfile::equal(&sig, &sig2));
            }
            None => t.check("refused", i, false),
        }
        t.check("verify", i, verify(stateless, &pk, &msg, &sig));
        t.check("as the other scheme", i, !verify(!stateless, &pk, &msg, &sig));
        t.check("short signature", i, !verify(stateless, &pk, &msg, &sig[..sig.len() - 1]));
        t.check("short message", i, !verify(stateless, &pk, &msg[..39], &sig));
        let bad = r.hex("bad");
        let mut k = 0;
        while k + 1 < bad.len() {
            let mut other = copy(&sig);
            other[bad[k] as usize * 256 + bad[k + 1] as usize] ^= 1;
            t.check("damaged signature", i, !verify(stateless, &pk, &msg, &other));
            k += 2;
        }
        if !stateless {
            match lean::xmss::keygen(&r.hex("seed"), r.num("first") as u32, r.num("last") as u32) {
                Some(key) => {
                    let past = lean::xmss::sign(&key, (r.num("last") as u32).wrapping_add(1), &msg);
                    t.check("leaf outside the key", i, past.is_none());
                }
                None => t.check("refused", i, false),
            }
        }
        i += 1;
    }
    t.finish("lean");
}
