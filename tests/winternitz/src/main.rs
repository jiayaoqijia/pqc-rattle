// Known-answer tests for Solana's Winternitz signature.

use katfile::Tally;

fn to32(v: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = v[i];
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
        let seed = to32(&r.hex("seed"));
        let digest = to32(&r.hex("digest"));
        let pk = r.hex("pk");
        let mut sig = r.hex("sig");
        let good = r.num("pass") == 1;
        t.check("public key", i, katfile::equal(&winternitz::public_key(&seed), &pk));
        t.check("verify", i, winternitz::verify(&pk, &digest, &sig) == good);
        if good {
            match winternitz::sign(&seed, &digest, &sig[..winternitz::SALT_LEN]) {
                Some(s) => t.check("sign", i, katfile::equal(&s, &sig)),
                None => t.check("sign refused", i, false),
            }
            match winternitz::find_salt(&pk, &digest, &sig[..winternitz::SALT_LEN]) {
                Some(salt) => match winternitz::sign(&seed, &digest, &salt) {
                    Some(s) => t.check("own salt", i, winternitz::verify(&pk, &digest, &s)),
                    None => t.check("own salt refused", i, false),
                },
                None => t.check("no salt", i, false),
            }
            t.check("short signature", i, !winternitz::verify(&pk, &digest, &sig[..1176]));
            t.check("short key", i, !winternitz::verify(&pk[..49], &digest, &sig));
            t.check("bad salt", i, winternitz::sign(&seed, &digest, &[0; 25]).is_none());
            // Each element of the signature counts.
            let mut j = 0;
            while j < 36 {
                let at = winternitz::SALT_LEN + 32 * j + j % 32;
                sig[at] ^= 1;
                t.check("damaged element", i, !winternitz::verify(&pk, &digest, &sig));
                sig[at] ^= 1;
                j += 1;
            }
        }
        i += 1;
    }
    t.finish("winternitz");
}
