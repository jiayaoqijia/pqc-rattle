// Known-answer tests for HQC against the test files of the 2026-10-12
// version. The random bytes of each case come from its seed, as in NIST's
// generator.

use hqc::Params;
use katfile::{Record, Tally};
use nistrng::Drbg;

fn params(r: &Record) -> Params {
    if r.is("set", "HQC-1") {
        hqc::HQC1
    } else if r.is("set", "HQC-3") {
        hqc::HQC3
    } else if r.is("set", "HQC-5") {
        hqc::HQC5
    } else {
        panic!("unknown set")
    }
}

fn append(a: &mut Vec<u8>, b: &[u8]) {
    let mut i = 0;
    while i < b.len() {
        a.push(b[i]);
        i += 1;
    }
}

/// What a ciphertext that fails the check gives:
/// SHA3-256(SHA3-256(pk || 1) || sigma || ct || 3).
fn rejected(p: &Params, pk: &[u8], sk: &[u8], ct: &[u8]) -> [u8; 32] {
    let mut seed = sk.to_vec();
    seed.push(p.k_len() as u8);
    let mut derived = vec![0u8; 32 + p.k_len()];
    sha3::shake256(&seed, &mut derived);
    let mut pk1 = pk.to_vec();
    pk1.push(1);
    let mut all = sha3::sha3_256(&pk1).to_vec();
    append(&mut all, &derived[32..]);
    append(&mut all, ct);
    all.push(3);
    sha3::sha3_256(&all)
}

/// Spoils `count` whole symbols of an encoded message, and a few bits of
/// every other one. The noise of real ciphertexts seldom gets past the inner
/// code, so the known answers alone would hardly test the outer one.
fn spoil(p: &Params, code: &[u8], count: usize, rng: &mut Drbg) -> Vec<u8> {
    let symbols = (p.code_len() / 16) / copies(p);
    let each = p.code_len() / symbols;
    let mut out = code.to_vec();
    // The first `count` symbols of a random order are the ones to spoil.
    let mut order: Vec<usize> = Vec::new();
    let mut i = 0;
    while i < symbols {
        order.push(i);
        i += 1;
    }
    let r = rng.bytes(symbols);
    i = symbols - 1;
    while i > 0 {
        let j = r[i] as usize % (i + 1);
        let x = order[i];
        order[i] = order[j];
        order[j] = x;
        i -= 1;
    }
    let noise = rng.bytes(p.code_len());
    // Adding another codeword's symbol gives a wrong symbol of random value.
    let other = hqc::encode(p, &rng.bytes(p.k_len())).expect("the message has k bytes");
    i = 0;
    while i < symbols {
        let at = order[i] * each;
        let mut zero = true;
        let mut j = 0;
        while j < each {
            zero = zero && other[at + j] == 0;
            j += 1;
        }
        j = 0;
        while j < each {
            if i < count {
                out[at + j] ^= if zero { 0xff } else { other[at + j] };
            }
            if j % 8 == 0 {
                out[at + j] ^= 1 << (noise[at + j] % 8) as u32;
            }
            j += 1;
        }
        i += 1;
    }
    out
}

fn copies(p: &Params) -> usize {
    // n1 = k + 2 * delta symbols of 16 bytes a copy.
    p.code_len() / (16 * (p.k_len() + 2 * p.max_errors()))
}

fn main() {
    let records = katfile::load_from_args();
    let mut t = Tally::new();
    let mut i = 0;
    while i < records.len() {
        let r = &records[i];
        let p = params(r);
        let pk = r.hex("pk");
        let sk = r.hex("sk");
        let ct = r.hex("ct");
        let ss = r.hex("ss");
        let mut rng = Drbg::new(&r.hex("seed"));
        match hqc::keygen(&p, &rng.bytes(32)) {
            Some((pk2, sk2)) => {
                t.check("keygen pk", i, katfile::equal(&pk, &pk2));
                t.check("keygen sk", i, katfile::equal(&sk, &sk2));
            }
            None => t.check("keygen refused", i, false),
        }
        let m = rng.bytes(p.k_len());
        let salt = rng.bytes(16);
        match hqc::encaps(&p, &pk, &m, &salt) {
            Some((c, k)) => {
                t.check("encaps ct", i, katfile::equal(&c, &ct));
                t.check("encaps ss", i, katfile::equal(&k, &ss));
            }
            None => t.check("encaps refused", i, false),
        }
        match hqc::decaps(&p, &sk, &ct) {
            Some(k) => t.check("decaps ss", i, katfile::equal(&k, &ss)),
            None => t.check("decaps refused", i, false),
        }

        // One flipped bit in u, v or the salt, by turns. The code corrects
        // the first two, so only the comparison catches them.
        let mut bad = ct.clone();
        let third = bad.len() / 2;
        let at = if i % 3 == 0 {
            (i * 97) % third
        } else if i % 3 == 1 {
            third + 100 + (i * 89) % (third - 200)
        } else {
            bad.len() - 1 - i % 16
        };
        bad[at] ^= 1 << (i % 8) as u32;
        match hqc::decaps(&p, &sk, &bad) {
            Some(k) => {
                let want = rejected(&p, &pk, &sk, &bad);
                t.check("damaged ct", i, katfile::equal(&k, &want));
            }
            None => t.check("damaged ct refused", i, false),
        }
        t.check("short ct", i, hqc::decaps(&p, &sk, &ct[1..]).is_none());
        let mut high = pk.clone();
        let last = high.len() - 1;
        high[last] |= 0x80;
        t.check("pk past n", i, hqc::encaps(&p, &high, &m, &salt).is_none());

        // The code alone, with no errors, one, and as many as it corrects.
        let code = hqc::encode(&p, &m).expect("the message has k bytes");
        let counts = [0, 1, p.max_errors()];
        let mut j = 0;
        while j < counts.len() {
            let noisy = spoil(&p, &code, counts[j], &mut rng);
            match hqc::decode(&p, &noisy) {
                Some(got) => t.check("decode", i, katfile::equal(&got, &m)),
                None => t.check("decode refused", i, false),
            }
            j += 1;
        }
        let noisy = spoil(&p, &code, p.max_errors() + 1, &mut rng);
        match hqc::decode(&p, &noisy) {
            Some(got) => t.check("too many errors", i, !katfile::equal(&got, &m)),
            None => t.check("decode refused", i, false),
        }
        i += 1;
    }
    t.finish("hqc");
}
