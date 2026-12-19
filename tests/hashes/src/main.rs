// Known-answer tests for the hash kernels.

use katfile::Tally;

fn main() {
    let records = katfile::load_from_args();
    let mut t = Tally::new();
    let mut i = 0;
    while i < records.len() {
        let r = &records[i];
        let msg = r.hex("msg");
        let want = r.hex("md");
        if r.is("alg", "sha3-256") {
            t.check("sha3-256", i, katfile::equal(&sha3::sha3_256(&msg), &want));
        } else if r.is("alg", "sha3-512") {
            t.check("sha3-512", i, katfile::equal(&sha3::sha3_512(&msg), &want));
        } else if r.is("alg", "shake128") {
            let mut out = vec![0u8; want.len()];
            sha3::shake128(&msg, &mut out);
            t.check("shake128", i, katfile::equal(&out, &want));
        } else if r.is("alg", "shake256") {
            let mut out = vec![0u8; want.len()];
            sha3::shake256(&msg, &mut out);
            t.check("shake256", i, katfile::equal(&out, &want));
            // The same output squeezed in uneven pieces.
            let mut sp = sha3::Sponge::shake256();
            sp.absorb(&msg);
            let mut out2 = vec![0u8; want.len()];
            let mut done = 0;
            let mut step = 1;
            while done < out2.len() {
                let mut n = step;
                if n > out2.len() - done {
                    n = out2.len() - done;
                }
                sp.squeeze(&mut out2[done..done + n]);
                done += n;
                step = step * 3 + 1;
            }
            t.check("shake256 pieces", i, katfile::equal(&out2, &want));
        } else if r.is("alg", "sha256") {
            t.check("sha256", i, katfile::equal(&sha2::sha256(&msg), &want));
        } else if r.is("alg", "sha512") {
            t.check("sha512", i, katfile::equal(&sha2::sha512(&msg), &want));
        } else if r.is("alg", "hmac-sha256") {
            let key = r.hex("key");
            let parts: [&[u8]; 1] = [&msg];
            t.check("hmac-sha256", i, katfile::equal(&sha2::hmac_sha256(&key, &parts), &want));
        } else if r.is("alg", "hmac-sha512") {
            let key = r.hex("key");
            let parts: [&[u8]; 1] = [&msg];
            t.check("hmac-sha512", i, katfile::equal(&sha2::hmac_sha512(&key, &parts), &want));
        } else {
            t.check("unknown alg", i, false);
        }
        i += 1;
    }
    t.finish("hashes");
}
