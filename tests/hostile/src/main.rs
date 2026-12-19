// Calls every scheme with damaged and random keys, ciphertexts and
// signatures, and fails if any call panics. Also checks that good ones are
// refused when they are a byte too long or too short.
//
// usage: hostile <rounds> [seed] ; run from the repository root
//
// This is for rustc only: it catches panics, which Rattle can't, so there is
// no BUILD.bazel here. Whether input with other damage is refused is up to
// the known-answer tests.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::panic::{catch_unwind, set_hook, AssertUnwindSafe};

thread_local! {
    static LAST: RefCell<String> = const { RefCell::new(String::new()) };
}

/// Random bytes for the test's choices (xorshift64), not for keys.
struct Random(u64);

impl Random {
    fn next(&mut self) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 8) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0; N];
        a.copy_from_slice(&self.bytes(N));
        a
    }

    /// A damaged copy of `good`, in one of eight ways.
    fn damage(&mut self, good: &[u8], way: usize) -> Vec<u8> {
        let len = good.len();
        if len == 0 {
            return self.bytes(way % 40);
        }
        let mut v = good.to_vec();
        match way % 8 {
            0 => v = self.bytes(len),
            1 => v.fill(0),
            2 => v.fill(255),
            3 => (0..4).for_each(|_| v[self.next() % len] = self.next() as u8),
            4 => v[self.next() % len..].fill(255),
            5 => v = { let n = self.next() % (len + 40); self.bytes(n) },
            6 => v[len.saturating_sub(16)..].iter_mut().for_each(|b| *b = self.next() as u8),
            _ => v[..len.min(16)].iter_mut().for_each(|b| *b = self.next() as u8),
        }
        v
    }
}

#[derive(Default)]
struct Report {
    calls: usize,
    panics: BTreeMap<String, usize>,
    lengths: usize,
    accepted: BTreeMap<String, usize>,
}

impl Report {
    fn call<T>(&mut self, what: &str, f: impl FnOnce() -> T) {
        self.calls += 1;
        if catch_unwind(AssertUnwindSafe(f)).is_err() {
            let place = LAST.with(|l| l.borrow().clone());
            *self.panics.entry(format!("{what}: {place}")).or_default() += 1;
        }
    }

    /// Checks that `f` takes `good`, but not with bytes added or removed.
    fn exact(&mut self, what: &str, good: &[u8], f: impl Fn(&[u8]) -> bool) {
        assert!(f(good), "{what}: good input was refused");
        let longer = |extra: &[u8]| [good, extra].concat();
        let cut = |n: usize| good[..good.len() - n].to_vec();
        for bad in [longer(&[0]), longer(&[1]), longer(&[0; 64]), cut(1), cut(4), Vec::new()] {
            self.lengths += 1;
            if !matches!(catch_unwind(AssertUnwindSafe(|| f(&bad))), Ok(false)) {
                let change = bad.len() as i64 - good.len() as i64;
                *self.accepted.entry(format!("{what}, {change:+} bytes")).or_default() += 1;
            }
        }
    }
}

fn load(name: &str) -> Vec<katfile::Record> {
    let path = format!("vectors/{name}.txt");
    katfile::parse(&std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}")))
}

/// Damages the public key, the ciphertext and the secret key in turn.
fn kem(
    r: &mut Report,
    x: &mut Random,
    rounds: usize,
    name: &str,
    [pk, sk, ct]: [&[u8]; 3],
    encaps: impl Fn(&[u8]) -> bool,
    decaps: impl Fn(&[u8], &[u8]) -> bool,
) {
    r.exact(&format!("{name} public key"), pk, &encaps);
    r.exact(&format!("{name} ciphertext"), ct, |c| decaps(sk, c));
    r.exact(&format!("{name} secret key"), sk, |k| decaps(k, ct));
    for i in 0..rounds {
        let bad = x.damage(pk, i);
        r.call(&format!("{name} encaps, bad public key"), || encaps(&bad));
        let bad = x.damage(ct, i);
        r.call(&format!("{name} decaps, bad ciphertext"), || decaps(sk, &bad));
        let bad = x.damage(sk, i);
        r.call(&format!("{name} decaps, bad secret key"), || decaps(&bad, ct));
    }
}

/// The key pair and ciphertext of the first record of a set.
fn first(records: &[katfile::Record], set: &str) -> [Vec<u8>; 3] {
    let r = records.iter().find(|r| r.is("set", set)).unwrap_or_else(|| panic!("no set {set}"));
    [r.hex("pk"), r.hex("sk"), r.hex("ct")]
}

fn kems(r: &mut Report, x: &mut Random, rounds: usize) {
    for p in [mlkem::MLKEM512, mlkem::MLKEM768, mlkem::MLKEM1024] {
        let (ek, dk) = mlkem::keygen(&p, &x.array(), &x.array());
        let m = x.array();
        let (ct, _) = mlkem::encaps(&p, &ek, &m).expect("good key");
        kem(r, x, rounds, "mlkem", [&ek, &dk, &ct], |k| mlkem::encaps(&p, k, &m).is_some(), |k, c| mlkem::decaps(&p, k, c).is_some());
        for i in 0..rounds {
            let bad = x.damage(&ek, i);
            r.call("mlkem check_ek", || mlkem::check_ek(&p, &bad));
            let bad = x.damage(&dk, i);
            r.call("mlkem check_dk", || mlkem::check_dk(&p, &bad));
        }
        let (pk, sk) = mlkem::kyber::keygen(&p, &x.array(), &x.array());
        let (ct, _) = mlkem::kyber::encaps(&p, &pk, &m).expect("good key");
        kem(r, x, rounds, "kyber", [&pk, &sk, &ct], |k| mlkem::kyber::encaps(&p, k, &m).is_some(), |k, c| mlkem::kyber::decaps(&p, k, c).is_some());
    }
    let records = load("ntruprime");
    for (set, p) in [
        ("sntrup653", ntruprime::SNTRUP653),
        ("sntrup761", ntruprime::SNTRUP761),
        ("sntrup857", ntruprime::SNTRUP857),
        ("sntrup953", ntruprime::SNTRUP953),
        ("sntrup1013", ntruprime::SNTRUP1013),
        ("sntrup1277", ntruprime::SNTRUP1277),
        ("ntrulpr653", ntruprime::NTRULPR653),
        ("ntrulpr761", ntruprime::NTRULPR761),
        ("ntrulpr857", ntruprime::NTRULPR857),
        ("ntrulpr953", ntruprime::NTRULPR953),
        ("ntrulpr1013", ntruprime::NTRULPR1013),
        ("ntrulpr1277", ntruprime::NTRULPR1277),
    ] {
        let [pk, sk, ct] = first(&records, set);
        let rand = x.bytes(p.encaps_rand_len());
        kem(r, x, rounds, set, [&pk, &sk, &ct], |k| ntruprime::encaps(&p, k, &rand).is_some(), |k, c| ntruprime::decaps(&p, k, c).is_some());
    }
    {
        use ntruprime::sntrup4591761::{decaps, encaps, RAND_LEN};
        let [pk, sk, ct] = first(&load("sntrup4591761"), "sntrup4591761");
        let rand = x.bytes(RAND_LEN);
        kem(r, x, rounds, "sntrup4591761", [&pk, &sk, &ct], |k| encaps(k, &rand).is_some(), |k, c| decaps(k, c).is_some());
    }
    let records = load("ntru");
    for (set, p) in [
        ("ntruhps2048509", ntru::HPS2048509),
        ("ntruhps2048677", ntru::HPS2048677),
        ("ntruhps4096821", ntru::HPS4096821),
        ("ntruhps40961229", ntru::HPS40961229),
        ("ntruhrss701", ntru::HRSS701),
        ("ntruhrss1373", ntru::HRSS1373),
    ] {
        let [pk, sk, ct] = first(&records, set);
        let rand = x.bytes(p.pair_rand_len());
        kem(r, x, rounds, set, [&pk, &sk, &ct], |k| ntru::encaps(&p, k, &rand).is_some(), |k, c| ntru::decaps(&p, k, c).is_some());
    }
    let records = load("frodo");
    for (set, p) in [
        ("frodokem640shake", frodo::FRODO640_SHAKE),
        ("frodokem976shake", frodo::FRODO976_SHAKE),
        ("frodokem1344shake", frodo::FRODO1344_SHAKE),
        ("efrodokem640aes", frodo::EFRODO640_AES),
        ("efrodokem1344aes", frodo::EFRODO1344_AES),
    ] {
        let [pk, sk, ct] = first(&records, set);
        let rand = x.bytes(p.encaps_rand_len());
        kem(r, x, rounds, set, [&pk, &sk, &ct], |k| frodo::encaps(&p, k, &rand).is_some(), |k, c| frodo::decaps(&p, k, c).is_some());
    }
    let records = load("hqc");
    for (set, p) in [("HQC-1", hqc::HQC1), ("HQC-3", hqc::HQC3), ("HQC-5", hqc::HQC5)] {
        let [pk, sk, ct] = first(&records, set);
        let (m, salt) = (x.bytes(p.k_len()), x.bytes(16));
        kem(r, x, rounds, set, [&pk, &sk, &ct], |k| hqc::encaps(&p, k, &m, &salt).is_some(), |k, c| hqc::decaps(&p, k, c).is_some());
    }
}

/// The shares that both sides send, and the KEM's secret key.
fn hybrids(r: &mut Report, x: &mut Random, rounds: usize) {
    let [old_pk, old_sk, _] = first(&load("ntruprime"), "sntrup761");
    let (d, z) = (x.array(), x.array());
    let (pk768, sk768) = mlkem::keygen(&mlkem::MLKEM768, &d, &z);
    let (pk1024, sk1024) = mlkem::keygen(&mlkem::MLKEM1024, &d, &z);
    for (name, p, pk, sk) in [
        ("X25519MLKEM768", hybrid::X25519MLKEM768, &pk768, &sk768),
        ("X25519MLKEM1024", hybrid::X25519MLKEM1024, &pk1024, &sk1024),
        ("mlkem768x25519-sha256", hybrid::MLKEM768X25519_SHA256, &pk768, &sk768),
        ("sntrup761x25519-sha512", hybrid::SNTRUP761X25519_SHA512, &old_pk, &old_sk),
    ] {
        let (secret, rand) = (x.array(), x.bytes(p.respond_rand_len()));
        let client = hybrid::client_share(&p, pk, &secret).expect("good key");
        let (server, _) = hybrid::respond(&p, &client, &rand).expect("good share");
        kem(r, x, rounds, name, [&client, sk, &server], |c| hybrid::respond(&p, c, &rand).is_some(), |k, s| hybrid::finish(&p, k, &secret, s).is_some());
        r.exact(&format!("{name} randomness"), &rand, |v| hybrid::respond(&p, &client, v).is_some());
        r.exact(&format!("{name} KEM key"), pk, |k| hybrid::client_share(&p, k, &secret).is_some());
    }
    let (sk, rand) = (x.array(), x.bytes(64));
    let pk = hybrid::xwing::public_key(&sk);
    let (ct, _) = hybrid::xwing::encaps(&pk, &rand).expect("good key");
    r.exact("xwing public key", &pk, |k| hybrid::xwing::encaps(k, &rand).is_some());
    r.exact("xwing randomness", &rand, |v| hybrid::xwing::encaps(&pk, v).is_some());
    r.exact("xwing ciphertext", &ct, |c| hybrid::xwing::decaps(&sk, c).is_some());
    for i in 0..rounds {
        let bad = x.damage(&pk, i);
        r.call("xwing encaps, bad public key", || hybrid::xwing::encaps(&bad, &rand));
        let bad = x.damage(&ct, i);
        r.call("xwing decaps, bad ciphertext", || hybrid::xwing::decaps(&sk, &bad));
    }
}

type Verify = fn(&[u8], &[u8], &[u8]) -> bool;

fn lean_signatures(r: &mut Report, x: &mut Random, rounds: usize) {
    for v in load("lean") {
        let (name, verify) = if v.is("op", "sphincs") { ("leansphincs", lean::sphincs::verify as Verify) } else { ("leanxmss", lean::xmss::verify as Verify) };
        let (pk, msg, sig) = (v.hex("pk"), v.hex("msg"), v.hex("sig"));
        r.exact(&format!("{name} public key"), &pk, |k| verify(k, &msg, &sig));
        r.exact(&format!("{name} message"), &msg, |m| verify(&pk, m, &sig));
        r.exact(&format!("{name} signature"), &sig, |s| verify(&pk, &msg, s));
        for i in 0..rounds {
            let bad = x.damage(&pk, i);
            r.call(&format!("{name} verify, bad public key"), || verify(&bad, &msg, &sig));
            let bad = x.damage(&sig, i);
            r.call(&format!("{name} verify, bad signature"), || verify(&pk, &msg, &bad));
        }
    }
    let seed = x.bytes(32);
    for (first, last) in [(1, 0), (0, u32::MAX), (u32::MAX, 0), (0, 1 << 24)] {
        r.call("leanxmss keygen, bad range", || lean::xmss::keygen(&seed, first, last).is_none());
    }
    let key = lean::xmss::keygen(&seed, 5, 6).expect("a good range");
    for leaf in [0, 4, 5, 6, 7, u32::MAX] {
        r.call("leanxmss sign, any leaf", || lean::xmss::sign(&key, leaf, &[7; 40]));
        r.call("leanxmss sign, short message", || lean::xmss::sign(&key, leaf, &[7; 39]));
    }
    r.call("leanxmss leaf of nothing", || lean::xmss::leaf_of(&[]));
    for kept in [0, 9, 11, 24, usize::MAX] {
        r.call("leansphincs keygen, bad size", || lean::sphincs::keygen(&seed, kept).is_none());
    }
    r.call("leansphincs keygen, short seed", || lean::sphincs::keygen(&seed[1..], lean::sphincs::STANDARD).is_none());
}

fn lattice_signatures(r: &mut Report, x: &mut Random, rounds: usize) {
    for n in [512, 1024] {
        let (pk, sk) = (0..).find_map(|_| falcon::keygen(n, &x.bytes(falcon::SEED_LEN))).expect("some seed works");
        let (msg, nonce, seed) = (x.bytes(40), x.bytes(falcon::NONCE_LEN), x.bytes(falcon::SEED_LEN));
        let sig = falcon::sign(&sk, &msg, &nonce, &seed).expect("good key");
        r.exact("falcon public key", &pk, |k| falcon::verify(k, &msg, &nonce, &sig));
        r.exact("falcon nonce", &nonce, |v| falcon::verify(&pk, &msg, v, &sig));
        r.exact("falcon signature", &sig, |s| falcon::verify(&pk, &msg, &nonce, s));
        r.exact("falcon secret key", &sk, |k| falcon::sign(k, &msg, &nonce, &seed).is_some());
        for i in 0..rounds {
            let bad = x.damage(&pk, i);
            r.call("falcon verify, bad public key", || falcon::verify(&bad, &msg, &nonce, &sig));
            let bad = x.damage(&sig, i);
            r.call("falcon verify, bad signature", || falcon::verify(&pk, &msg, &nonce, &bad));
            r.call("falcon open, bad message", || falcon::open(&pk, &bad));
            let mut bad = x.damage(&sk, i);
            r.call("falcon sign, bad secret key", || falcon::sign(&bad, &msg, &nonce, &seed));
            if !bad.is_empty() {
                bad[0] = sk[0];
            }
            r.call("falcon sign, bad secret key body", || falcon::sign(&bad, &msg, &nonce, &seed));
        }
    }
    for p in [mldsa::MLDSA44, mldsa::MLDSA65, mldsa::MLDSA87] {
        let (pk, sk) = mldsa::keygen(&p, &x.array());
        let (msg, rnd) = (x.bytes(50), x.array());
        let sig = mldsa::sign(&p, &sk, &msg, &[], &rnd).expect("good key");
        r.exact("mldsa public key", &pk, |k| mldsa::verify(&p, k, &msg, &[], &sig));
        r.exact("mldsa signature", &sig, |s| mldsa::verify(&p, &pk, &msg, &[], s));
        r.exact("mldsa secret key", &sk, |k| mldsa::sign(&p, k, &msg, &[], &rnd).is_some());
        for i in 0..rounds {
            let bad = x.damage(&pk, i);
            r.call("mldsa verify, bad public key", || mldsa::verify(&p, &bad, &msg, &[], &sig));
            let mut bad = x.damage(&sig, i);
            r.call("mldsa verify, bad signature", || mldsa::verify(&p, &pk, &msg, &[], &bad));
            bad = sig.clone();
            let at = sig.len() - 1 - x.next() % 80;
            bad[at] = x.next() as u8;
            r.call("mldsa verify, bad hint", || mldsa::verify(&p, &pk, &msg, &[], &bad));
            let len = x.next() % 400;
            let ctx = x.bytes(len);
            r.call("mldsa verify, any context", || mldsa::verify(&p, &pk, &msg, &ctx, &sig));
            r.call("mldsa verify, any pre-hash", || mldsa::verify_prehash(&p, &pk, &msg, &ctx, i as u8, &sig));
            let bad = x.damage(&sk, i);
            r.call("mldsa sign, bad secret key", || mldsa::sign(&p, &bad, &msg, &[], &rnd));
        }
    }
}

/// Makes the 32-bit words at the front small, so that they often name a
/// parameter set other than the right one.
fn other_types(x: &mut Random, v: &mut [u8], words: usize) {
    for word in v.chunks_exact_mut(4).take(words) {
        word.copy_from_slice(&[0, 0, 0, (x.next() % 60) as u8]);
    }
}

fn hash_signatures(r: &mut Report, x: &mut Random, rounds: usize) {
    let msg = x.bytes(40);
    for p in [slhdsa::SLH_DSA_SHA2_128F, slhdsa::SLH_DSA_SHAKE_192F, slhdsa::SLH_DSA_SHA2_256S, slhdsa::SLH_DSA_BLAKE2S_128S, slhdsa::SLH_DSA_BLAKE2S_TAGGED_128S] {
        let (pk, sk, sig) = (x.bytes(p.pk_len()), x.bytes(p.sk_len()), x.bytes(p.sig_len()));
        for i in 0..rounds {
            let bad = x.damage(&pk, i);
            r.call("slhdsa verify, bad public key", || slhdsa::slh_verify(&p, &msg, &sig, &[], &bad));
            let bad = x.damage(&sig, i);
            r.call("slhdsa verify, bad signature", || slhdsa::slh_verify(&p, &msg, &bad, &[], &pk));
            let len = x.next() % 400;
            let ctx = x.bytes(len);
            r.call("slhdsa verify, any pre-hash", || slhdsa::hash_slh_verify(&p, &msg, &sig, &ctx, i as u32 % 9, &pk));
        }
        // The small sets take seconds for each signature.
        for i in 0..if p.sig_len() == slhdsa::SLH_DSA_SHA2_128F.sig_len() { rounds.min(16) } else { 0 } {
            let bad = x.damage(&sk, i);
            r.call("slhdsa sign, bad secret key", || slhdsa::slh_sign(&p, &msg, &[], &bad, None));
            let rnd = x.bytes(3 * i);
            r.call("slhdsa sign, bad randomness", || slhdsa::slh_sign(&p, &msg, &[], &sk, Some(&rnd)));
        }
    }
    for v in load("lms").iter().filter(|v| v.has("pub") && v.has("msg") && v.has("sig") && !v.hex("sig").is_empty()) {
        let (pk, msg, sig) = (v.hex("pub"), v.hex("msg"), v.hex("sig"));
        for i in 0..rounds.min(16) {
            let (mut key, mut bad) = (x.damage(&pk, i), x.damage(&sig, i));
            for words in [0, 3] {
                other_types(x, &mut key, words);
                other_types(x, &mut bad, words);
                r.call("lms verify, bad public key", || lms::lms_verify(&key, &msg, &sig));
                r.call("hss verify, bad public key", || lms::hss_verify(&key, &msg, &sig));
                r.call("lms verify, bad signature", || lms::lms_verify(&pk, &msg, &bad));
                r.call("hss verify, bad signature", || lms::hss_verify(&pk, &msg, &bad));
            }
        }
    }
    for p in [slhdsa::SLH_DSA_SHA2_128F, slhdsa::SLH_DSA_SHAKE_192F, slhdsa::SLH_DSA_SHA2_256F, slhdsa::SLH_DSA_BLAKE2S_TAGGED_128S] {
        let seed = x.bytes(p.pk_len() / 2);
        let (sk, pk) = slhdsa::slh_keygen_internal(&p, &seed, &seed, &seed).expect("right lengths");
        let sig = slhdsa::slh_sign(&p, &msg, &[], &sk, None).expect("good key");
        r.exact("slhdsa public key", &pk, |k| slhdsa::slh_verify(&p, &msg, &sig, &[], k));
        r.exact("slhdsa signature", &sig, |s| slhdsa::slh_verify(&p, &msg, s, &[], &pk));
        r.exact("slhdsa secret key", &sk, |k| slhdsa::slh_sign(&p, &msg, &[], k, None).is_some());
    }
    for v in load("lms").iter().filter(|v| v.has("pub") && v.has("msg") && v.has("sig")) {
        let (pk, msg, sig) = (v.hex("pub"), v.hex("msg"), v.hex("sig"));
        for (name, verify) in [("lms", lms::lms_verify as fn(&[u8], &[u8], &[u8]) -> bool), ("hss", lms::hss_verify)] {
            if verify(&pk, &msg, &sig) {
                r.exact(&format!("{name} public key"), &pk, |k| verify(k, &msg, &sig));
                r.exact(&format!("{name} signature"), &sig, |s| verify(&pk, &msg, s));
            }
        }
    }
    let set = lms::lms_params(lms::LMS_SHA256_M32_H5).expect("known set");
    let ots = lms::ots_params(lms::LMOTS_SHA256_N32_W8).expect("known set");
    for len in 0..40 {
        let any = x.bytes(len);
        r.call("lms sign, any seed", || lms::lms_sign(&set, &ots, &[1; 16], &any, 3, &msg));
        r.call("lms sign, any identifier", || lms::lms_sign(&set, &ots, &any, &[2; 32], 3, &msg));
    }
    for q in [31, 32, 33, 1 << 31, u32::MAX] {
        r.call("lms sign, any leaf", || lms::lms_sign(&set, &ots, &[1; 16], &[2; 32], q, &msg));
    }
    for v in load("xmss").iter().filter(|v| v.is("op", "verify")) {
        let (pk, msg, sig) = (v.hex("pk"), v.hex("msg"), v.hex("sig"));
        if xmss::xmss_verify(&pk, &msg, &sig) {
            r.exact("xmss public key", &pk, |k| xmss::xmss_verify(k, &msg, &sig));
            r.exact("xmss signature", &sig, |s| xmss::xmss_verify(&pk, &msg, s));
        }
        for i in 0..rounds.min(16) {
            let (mut key, bad) = (x.damage(&pk, i), x.damage(&sig, i));
            for words in [0, 1] {
                other_types(x, &mut key, words);
                r.call("xmss verify, bad public key", || xmss::xmss_verify(&key, &msg, &sig));
                r.call("xmssmt verify, bad public key", || xmss::xmssmt_verify(&key, &msg, &sig));
            }
            r.call("xmss verify, bad signature", || xmss::xmss_verify(&pk, &msg, &bad));
            // The right lengths for some set of XMSS^MT, with random contents.
            let oid = 1 + x.next() as u32 % 56;
            if let Some(p) = xmss::xmssmt_params(oid) {
                let (mut key, sig) = (x.bytes(p.pk_len()), x.bytes(p.sig_len()));
                key[..4].copy_from_slice(&oid.to_be_bytes());
                r.call("xmssmt verify, random", || xmss::xmssmt_verify(&key, &msg, &sig));
            }
        }
    }
    let sk = load("xmss").iter().find(|v| v.is("op", "sign")).expect("a signing case").hex("sk");
    for index in [1023u32, 1024, 1025, u32::MAX] {
        let mut key = sk.clone();
        key[4..8].copy_from_slice(&index.to_be_bytes());
        r.call("xmss sign, any index", || xmss::xmss_sign(&key, &msg));
        r.call("xmss sign, short key", || xmss::xmss_sign(&key[..index as usize % 64], &msg));
    }
}

/// Damages the public key and the signature in turn.
fn signature(
    r: &mut Report,
    x: &mut Random,
    rounds: usize,
    name: &str,
    [pk, sig]: [&[u8]; 2],
    verify: impl Fn(&[u8], &[u8]) -> bool,
) {
    r.exact(&format!("{name} public key"), pk, |k| verify(k, sig));
    r.exact(&format!("{name} signature"), sig, |s| verify(pk, s));
    for i in 0..rounds {
        let bad = x.damage(pk, i);
        r.call(&format!("{name} verify, bad public key"), || verify(&bad, sig));
        let bad = x.damage(sig, i);
        r.call(&format!("{name} verify, bad signature"), || verify(pk, &bad));
    }
}

/// The hash-based signatures that single blockchains use.
fn chain_signatures(r: &mut Report, x: &mut Random, rounds: usize) {
    let msg = x.bytes(50);
    let long = x.bytes(256);

    let (secret, seed) = (x.bytes(bonsai::SECRET_LEN), x.bytes(bonsai::SEED_LEN));
    let (pk, sk) = bonsai::keygen(bonsai::REGULAR, &secret, &seed).expect("right lengths");
    let leaves = bonsai::top_leaves(&sk).expect("good key");
    let sig = bonsai::sign_with_leaves(&sk, &leaves, &msg, &[]).expect("good key");
    signature(r, x, rounds, "bonsai", [&pk, &sig], |k, s| bonsai::verify(k, &msg, &[], s));
    r.exact("bonsai leaves", &leaves, |l| bonsai::sign_with_leaves(&sk, l, &msg, &[]).is_some());
    r.call("bonsai verify, long context", || assert!(!bonsai::verify(&pk, &msg, &long, &sig)));
    r.call("bonsai sign, long context", || assert!(bonsai::sign_with_leaves(&sk, &leaves, &msg, &long).is_none()));
    r.call("bonsai keygen, unknown mode", || assert!(bonsai::keygen(2, &secret, &seed).is_none()));
    r.call("bonsai keygen, short secret", || assert!(bonsai::keygen(0, &secret[1..], &seed).is_none()));
    for i in 0..rounds {
        // A custody key takes seconds, so the mode stays.
        let mut bad = x.damage(&sk, i);
        if !bad.is_empty() {
            bad[0] = 0;
        }
        r.call("bonsai sign, bad secret key", || bonsai::sign_with_leaves(&bad, &leaves, &msg, &[]));
        let bad = x.damage(&leaves, i);
        r.call("bonsai sign, bad leaves", || bonsai::sign_with_leaves(&sk, &bad, &msg, &[]));
        let bad = x.damage(&sig, i);
        r.call("bonsai canonical, bad signature", || bonsai::is_canonical(&pk, &msg, &[], &bad));
    }

    let seed = x.bytes(shrincs::SEED_LEN);
    for (shape, depth) in [(shrincs::UNBALANCED, 255), (shrincs::UNBALANCED, 1), (shrincs::BALANCED, 4)] {
        let (sk, pk) = shrincs::shrincs_keygen(&seed, shape, depth).expect("a known structure");
        let last = if shape == shrincs::BALANCED { 15 } else { depth as u64 };
        for counter in [0, last] {
            let (sig, _) = shrincs::shrincs_sign(&msg, &[], &sk, Some(counter), None).expect("good key");
            signature(r, x, rounds, "shrincs", [&pk, &sig], |k, s| shrincs::shrincs_verify(&msg, s, &[], k));
            // Every height, which decides the length.
            for height in 0..=255 {
                let mut bad = sig.clone();
                bad[0] = height;
                r.call("shrincs verify, any height", || assert!(height == sig[0] || !shrincs::shrincs_verify(&msg, &bad, &[], &pk)));
                if height < 255 {
                    let mut bad = x.bytes(shrincs::sf_sig_len(255 - height));
                    bad[0] = height;
                    r.call("shrincs verify, random", || assert!(!shrincs::shrincs_verify(&msg, &bad, &[], &pk)));
                }
            }
        }
        for i in 0..rounds {
            // Deep balanced trees take too long.
            let mut bad = x.damage(&sk, i);
            if bad.len() > 65 {
                (bad[64], bad[65]) = (shape, depth);
            }
            r.call("shrincs sign, bad secret key", || shrincs::shrincs_sign(&msg, &[], &bad, Some(i as u64), None));
            r.call("shrincs public key, bad secret key", || shrincs::shrincs_pubkey_from_seckey(&bad));
        }
        r.call("shrincs sign, long context", || assert!(shrincs::shrincs_sign(&msg, &long, &sk, Some(0), None).is_none()));
        r.call("shrincs sign, short randomness", || assert!(shrincs::shrincs_sign(&msg, &[], &sk, None, Some(&long[..15])).is_none()));
    }
    let (sk, pk) = shrincs::shrincs_keygen(&seed, shrincs::UNBALANCED, 3).expect("a known structure");
    // Past the last leaf, and without a counter, the signature is stateless.
    for counter in [Some(4), Some(u64::MAX), None] {
        let (sig, next) = shrincs::shrincs_sign(&msg, &[], &sk, counter, None).expect("good key");
        assert!(sig.len() == shrincs::SL_SIG_LEN && next.is_none());
        signature(r, x, rounds.min(8), "shrincs stateless", [&pk, &sig], |k, s| shrincs::shrincs_verify(&msg, s, &[], k));
    }
    for (shape, depth) in [(0, 0), (1, 0), (1, 33), (1, 255), (2, 5), (255, 255)] {
        r.call("shrincs keygen, unknown structure", || assert!(shrincs::shrincs_keygen(&seed, shape, depth).is_none()));
    }

    let digest: [u8; 32] = x.array();
    let sk = x.bytes(wotsc::SK_LEN);
    let pk = wotsc::wotsc_pubkey(&sk).expect("right length");
    let sig = wotsc::wotsc_sign(&digest, &sk).expect("right lengths");
    signature(r, x, rounds, "wotsc", [&pk, &sig], |k, s| wotsc::wotsc_verify(&digest, s, k));
    r.exact("wotsc digest", &digest, |m| wotsc::wotsc_verify(m, &sig, &pk));
    r.exact("wotsc digest to sign", &digest, |m| wotsc::wotsc_sign(m, &sk).is_some());
    r.exact("wotsc secret key", &sk, |k| wotsc::wotsc_sign(&digest, k).is_some());
    r.exact("wotsc secret key for its public key", &sk, |k| wotsc::wotsc_pubkey(k).is_some());

    let seed: [u8; 32] = x.array();
    let pk = winternitz::public_key(&seed);
    let random = x.bytes(winternitz::SALT_LEN);
    let salt = winternitz::find_salt(&pk, &digest, &random).expect("right lengths");
    let sig = winternitz::sign(&seed, &digest, &salt).expect("a good salt");
    signature(r, x, rounds, "winternitz", [&pk, &sig], |k, s| winternitz::verify(k, &digest, s));
    r.exact("winternitz salt", &salt, |s| winternitz::sign(&seed, &digest, s).is_some());
    r.call("winternitz salt, short key", || assert!(winternitz::find_salt(&pk[1..], &digest, &random).is_none()));
    r.call("winternitz salt, short randomness", || assert!(winternitz::find_salt(&pk, &digest, &random[1..]).is_none()));

    let pk = lamport::public_key(&seed);
    let sig = lamport::sign(&seed, &digest);
    r.exact("lamport signature", &sig, |s| lamport::verify(&pk, &digest, s));
    for i in 0..rounds {
        let bad = x.damage(&sig, i);
        r.call("lamport verify, bad signature", || lamport::verify(&pk, &digest, &bad));
    }
    for len in [0, 1, 31, 32, 33, 200] {
        r.call("lamport derive, any path", || lamport::derive(&seed, &x.bytes(len)));
    }
}

/// UOV and Raccoon-G, which are in no standard yet.
fn other_signatures(r: &mut Report, x: &mut Random, rounds: usize) {
    let msg = x.bytes(50);
    let (seed, salt) = (x.bytes(uov::SEED_LEN), x.bytes(uov::SALT_LEN));
    for (name, p) in [("uov-Ip", uov::UOV_IP), ("uov-Is", uov::UOV_IS), ("uov-III", uov::UOV_III), ("uov-V", uov::UOV_V)] {
        let (pk, sk) = uov::keygen(&p, &seed).expect("right length");
        let expanded = uov::expand_pk(&p, &pk).expect("right length");
        let sig = uov::sign(&p, &sk, &msg, &salt).expect("right lengths");
        signature(r, x, rounds.min(8), name, [&pk, &sig], |k, s| uov::verify(&p, k, &msg, s));
        signature(r, x, rounds, &format!("{name} expanded"), [&expanded, &sig], |k, s| uov::verify(&p, k, &msg, s));
        r.exact(&format!("{name} secret key"), &sk, |k| uov::sign(&p, k, &msg, &salt).is_some());
        r.exact(&format!("{name} salt"), &salt, |s| uov::sign(&p, &sk, &msg, s).is_some());
        for i in 0..rounds.min(8) {
            // All zeros would make every linear system singular.
            let bad = x.damage(&sk, [0, 3, 4, 5, 6, 7][i % 6]);
            r.call(&format!("{name} sign, bad secret key"), || uov::sign(&p, &bad, &msg, &salt));
        }
        r.call(&format!("{name} sign, zero key"), || uov::sign(&p, &vec![0; p.sk_len()], &msg, &salt));
    }

    let (seed, random, code) = (x.bytes(raccoong::SEED_LEN), x.bytes(raccoong::RANDOM_LEN), x.bytes(raccoong::CHAIN_CODE_LEN));
    let (pk, sk) = raccoong::keygen(&seed).expect("right length");
    let sig = raccoong::sign(&sk, &msg, &random).expect("good key");
    signature(r, x, rounds, "raccoong", [&pk, &sig], |k, s| raccoong::verify(k, &msg, s));
    r.exact("raccoong secret key", &sk, |k| raccoong::sign(k, &msg, &random).is_some());
    r.exact("raccoong randomness", &random, |v| raccoong::sign(&sk, &msg, v).is_some());
    r.exact("raccoong seed", &seed, |v| raccoong::keygen(v).is_some());
    r.exact("raccoong chain code", &code, |c| raccoong::derive(&sk, c, 1).is_some());
    r.call("raccoong public child, hardened", || assert!(raccoong::derive_pk(&pk, &code, 1 << 31).is_none()));
    for i in 0..rounds {
        let bad = x.damage(&sk, i);
        r.call("raccoong sign, bad secret key", || raccoong::sign(&bad, &msg, &random));
        r.call("raccoong child, bad secret key", || raccoong::derive(&bad, &code, x.next() as u32));
        let bad = x.damage(&pk, i);
        r.call("raccoong public child, bad key", || raccoong::derive_pk(&bad, &code, x.next() as u32));
    }
}

fn main() {
    let number = |at| std::env::args().nth(at).map(|a| a.parse::<u64>().expect("a number"));
    let Some(rounds) = number(1) else {
        eprintln!("usage: hostile <rounds> [seed]");
        std::process::exit(2);
    };
    set_hook(Box::new(|info| {
        eprintln!("{info}");
        let place = info.location().map(|l| format!("{}:{}", l.file(), l.line()));
        LAST.with(|l| *l.borrow_mut() = place.unwrap_or_default());
    }));
    let mut x = Random(number(2).unwrap_or(1) | 1 << 63);
    let mut r = Report::default();
    kems(&mut r, &mut x, rounds as usize);
    hybrids(&mut r, &mut x, rounds as usize);
    lattice_signatures(&mut r, &mut x, rounds as usize);
    hash_signatures(&mut r, &mut x, rounds as usize);
    lean_signatures(&mut r, &mut x, rounds as usize);
    chain_signatures(&mut r, &mut x, rounds as usize);
    other_signatures(&mut r, &mut x, rounds as usize);
    for (what, times) in &r.panics {
        println!("{times} x {what}");
    }
    for (what, times) in &r.accepted {
        println!("{times} x accepted {what}");
    }
    println!("lengths: {} wrong lengths, {} accepted", r.lengths, r.accepted.values().sum::<usize>());
    println!("hostile: {} calls, {} panics", r.calls, r.panics.values().sum::<usize>());
    std::process::exit(if r.panics.is_empty() && r.accepted.is_empty() { 0 } else { 1 });
}
