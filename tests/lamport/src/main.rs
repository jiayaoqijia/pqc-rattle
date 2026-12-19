// Known-answer tests for Lamport signatures in the format of a Stacks vault.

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
        let k = lamport::derive(&to32(&r.hex("master")), &r.hex("path"));
        t.check("derive", i, katfile::equal(&k, &r.hex("k")));
        let key = lamport::public_key(&k);
        t.check("public key", i, katfile::equal(&key, &r.hex("key")));
        let digest = to32(&r.hex("digest"));
        let mut sig = lamport::sign(&k, &digest);
        t.check("signature", i, katfile::equal(&sha2::sha256(&sig), &r.hex("sig_hash")));
        t.check("verify", i, lamport::verify(&key, &digest, &sig));
        t.check("short signature", i, !lamport::verify(&key, &digest, &sig[32..]));
        // Every word counts, and so does every bit of the digest.
        let mut j = 0;
        while j < 512 {
            sig[32 * j + j % 32] ^= 1 << (j % 8) as u32;
            t.check("damaged word", i, !lamport::verify(&key, &digest, &sig));
            sig[32 * j + j % 32] ^= 1 << (j % 8) as u32;
            j += 1;
        }
        j = 0;
        while j < 256 {
            let mut other = digest;
            other[j / 8] ^= 1 << (j % 8) as u32;
            t.check("other digest", i, !lamport::verify(&key, &other, &sig));
            j += 1;
        }
        i += 1;
    }
    t.finish("lamport");
}
