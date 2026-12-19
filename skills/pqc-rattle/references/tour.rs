// One working call of every scheme in pqc-rattle. Run it from the repository:
//
//   cargo run --release -p tour            all of them
//   cargo run --release -p tour -- mldsa   one of them
//
// Each function stands alone, so copy the one that you need along with `fresh`.
// The signers here forget their state when the program ends. Yours must not:
// see the comments in the functions for LMS, XMSS, leanXMSS and SHRINCS.

use std::io::Read;

/// `n` random bytes from the operating system, on Linux and macOS. The crates
/// never draw any themselves. Elsewhere, use the getrandom crate.
fn fresh(n: usize) -> Vec<u8> {
    let mut bytes = vec![0; n];
    let mut source = std::fs::File::open("/dev/urandom").expect("no /dev/urandom");
    source.read_exact(&mut bytes).expect("no random bytes");
    bytes
}

fn fresh32() -> [u8; 32] {
    fresh(32).try_into().unwrap()
}

fn show(name: &str, public: usize, sent: usize) {
    println!("{name}: public key {public} bytes, signature or ciphertext {sent} bytes");
}

// Key exchange

fn mlkem() {
    let p = mlkem::MLKEM768;
    let (pk, sk) = mlkem::keygen(&p, &fresh32(), &fresh32());
    let (ct, theirs) = mlkem::encaps(&p, &pk, &fresh32()).expect("bad public key");
    let ours = mlkem::decaps(&p, &sk, &ct).expect("wrong length");
    assert_eq!(ours, theirs);
    show("ML-KEM-768", pk.len(), ct.len());
}

/// The TLS 1.3 group X25519MLKEM768. X25519MLKEM1024 takes keys of ML-KEM-1024.
fn hybrid() {
    let p = hybrid::X25519MLKEM768;
    // The client makes new keys for each connection.
    let (kem_pk, kem_sk) = mlkem::keygen(&mlkem::MLKEM768, &fresh32(), &fresh32());
    let x_secret = fresh32();
    let client = hybrid::client_share(&p, &kem_pk, &x_secret).expect("wrong length");
    // The server answers.
    let (server, theirs) = hybrid::respond(&p, &client, &fresh(p.respond_rand_len())).expect("bad share");
    // The client finishes.
    let ours = hybrid::finish(&p, &kem_sk, &x_secret, &server).expect("bad share");
    assert_eq!(ours, theirs);
    show("X25519MLKEM768", client.len(), server.len());
}

/// What OpenSSH calls sntrup761x25519-sha512.
fn ssh() {
    let p = hybrid::SNTRUP761X25519_SHA512;
    let (kem_pk, kem_sk) = sntrup_keys(&ntruprime::SNTRUP761);
    let x_secret = fresh32();
    let client = hybrid::client_share(&p, &kem_pk, &x_secret).expect("wrong length");
    let (server, theirs) = hybrid::respond(&p, &client, &fresh(p.respond_rand_len())).expect("bad share");
    let ours = hybrid::finish(&p, &kem_sk, &x_secret, &server).expect("bad share");
    assert_eq!(ours, theirs);
    show("sntrup761x25519-sha512", client.len(), server.len());
}

fn xwing() {
    let sk = fresh32();
    let pk = hybrid::xwing::public_key(&sk);
    let (ct, theirs) = hybrid::xwing::encaps(&pk, &fresh(64)).expect("bad public key");
    let ours = hybrid::xwing::decaps(&sk, &ct).expect("wrong length");
    assert_eq!(ours, theirs);
    show("X-Wing", pk.len(), ct.len());
}

/// Not post-quantum by itself.
fn x25519() {
    let (a, b) = (fresh32(), fresh32());
    let (a_pk, b_pk) = (x25519::public_key(&a), x25519::public_key(&b));
    let ours = x25519::agree(&a, &b_pk).expect("bad public key");
    assert_eq!(Some(ours), x25519::agree(&b, &a_pk));
    show("X25519", a_pk.len(), b_pk.len());
}

fn hqc() {
    let p = hqc::HQC1;
    let (pk, sk) = hqc::keygen(&p, &fresh(32)).expect("wrong length");
    let (ct, theirs) = hqc::encaps(&p, &pk, &fresh(p.k_len()), &fresh(16)).expect("bad public key");
    let ours = hqc::decaps(&p, &sk, &ct).expect("wrong length");
    assert_eq!(ours, theirs);
    show("HQC-1", pk.len(), ct.len());
}

fn frodo() {
    let p = frodo::FRODO640_SHAKE;
    let (pk, sk) = frodo::keygen(&p, &fresh(p.keygen_rand_len())).expect("wrong length");
    let (ct, theirs) = frodo::encaps(&p, &pk, &fresh(p.encaps_rand_len())).expect("wrong length");
    let ours = frodo::decaps(&p, &sk, &ct).expect("wrong length");
    assert_eq!(ours, theirs);
    show("FrodoKEM-640-SHAKE", pk.len(), ct.len());
}

fn ntru() {
    let p = ntru::HPS2048677;
    let (pk, sk) = ntru::keygen(&p, &fresh(p.pair_rand_len()), &fresh(32)).expect("wrong length");
    let (ct, theirs) = ntru::encaps(&p, &pk, &fresh(p.pair_rand_len())).expect("wrong length");
    let ours = ntru::decaps(&p, &sk, &ct).expect("wrong length");
    assert_eq!(ours, theirs);
    show("ntruhps2048677", pk.len(), ct.len());
}

/// Key generation returns None for the few g without an inverse, so it has to
/// loop. That happens for up to one in fifteen, depending on the size.
fn sntrup_keys(p: &ntruprime::Params) -> (Vec<u8>, Vec<u8>) {
    let n = p.poly_rand_len();
    loop {
        // The last argument is as long as an encoded small polynomial.
        if let Some(keys) = ntruprime::sntrup_keygen(p, &fresh(n), &fresh(n), &fresh((n / 4 + 3) / 4)) {
            return keys;
        }
    }
}

fn ntruprime() {
    let p = ntruprime::SNTRUP761;
    let (pk, sk) = sntrup_keys(&p);
    let (ct, theirs) = ntruprime::encaps(&p, &pk, &fresh(p.encaps_rand_len())).expect("wrong length");
    let ours = ntruprime::decaps(&p, &sk, &ct).expect("wrong length");
    assert_eq!(ours, theirs);
    show("sntrup761", pk.len(), ct.len());

    let p = ntruprime::NTRULPR761;
    let (pk, sk) = ntruprime::ntrulpr_keygen(&p, &fresh(32), &fresh(p.poly_rand_len()), &fresh(32)).expect("wrong length");
    let (ct, theirs) = ntruprime::encaps(&p, &pk, &fresh(p.encaps_rand_len())).expect("wrong length");
    let ours = ntruprime::decaps(&p, &sk, &ct).expect("wrong length");
    assert_eq!(ours, theirs);
    show("ntrulpr761", pk.len(), ct.len());
}

// Signatures

fn mldsa() {
    let p = mldsa::MLDSA65;
    let (pk, sk) = mldsa::keygen(&p, &fresh32());
    // The context says what the signature is for, in up to 255 bytes. The last
    // argument can be zeros, for a signature that is always the same.
    let sig = mldsa::sign(&p, &sk, b"message", b"my app v1", &fresh32()).expect("bad key or context");
    assert!(mldsa::verify(&p, &pk, b"message", b"my app v1", &sig));
    assert!(!mldsa::verify(&p, &pk, b"another", b"my app v1", &sig));
    show("ML-DSA-65", pk.len(), sig.len());
}

/// The secret key comes first here.
fn slhdsa() {
    let p = slhdsa::SLH_DSA_SHA2_128F;
    let n = p.pk_len() / 2;
    let (sk, pk) = slhdsa::slh_keygen_internal(&p, &fresh(n), &fresh(n), &fresh(n)).expect("wrong length");
    let sig = slhdsa::slh_sign(&p, b"message", b"", &sk, Some(&fresh(n))).expect("bad key or context");
    assert!(slhdsa::slh_verify(&p, b"message", &sig, b"", &pk));
    assert!(!slhdsa::slh_verify(&p, b"another", &sig, b"", &pk));
    show("SLH-DSA-SHA2-128f", pk.len(), sig.len());
}

/// The nonce goes with the signature: `verify` needs it too.
fn falcon() {
    let (pk, sk) = falcon::keygen(512, &fresh(48)).expect("wrong length");
    let nonce = fresh(40);
    let sig = falcon::sign(&sk, b"message", &nonce, &fresh(48)).expect("bad key");
    assert!(falcon::verify(&pk, b"message", &nonce, &sig));
    assert!(!falcon::verify(&pk, b"another", &nonce, &sig));
    show("Falcon-512", pk.len(), nonce.len() + sig.len());
}

fn uov() {
    let p = uov::UOV_IP;
    let (pk, sk) = uov::keygen(&p, &fresh(uov::SEED_LEN)).expect("wrong length");
    let sig = uov::sign(&p, &sk, b"message", &fresh(uov::SALT_LEN)).expect("bad key");
    assert!(uov::verify(&p, &pk, b"message", &sig));
    assert!(!uov::verify(&p, &pk, b"another", &sig));
    show("uov-Ip, compressed key", pk.len(), sig.len());
}

fn raccoong() {
    let (pk, sk) = raccoong::keygen(&fresh(raccoong::SEED_LEN)).expect("wrong length");
    let sig = raccoong::sign(&sk, b"message", &fresh(raccoong::RANDOM_LEN)).expect("bad key");
    assert!(raccoong::verify(&pk, b"message", &sig));
    assert!(!raccoong::verify(&pk, b"another", &sig));
    // Child 7, as a wallet would derive it: the public key alone is enough.
    let chain_code = fresh(raccoong::CHAIN_CODE_LEN);
    let (child_pk, _) = raccoong::derive(&sk, &chain_code, 7).expect("bad key");
    assert_eq!(Some(child_pk), raccoong::derive_pk(&pk, &chain_code, 7));
    show("Raccoon-G-44", pk.len(), sig.len());
}

/// Takes messages of exactly 40 bytes, so hash first.
fn leansphincs() {
    let key = lean::sphincs::keygen(&fresh(lean::SEED_LEN), lean::sphincs::STANDARD).expect("wrong length");
    let pk = lean::sphincs::public_key(&key);
    let msg = [1; lean::MESSAGE_LEN];
    let sig = lean::sphincs::sign(&key, &msg).expect("wrong length");
    assert!(lean::sphincs::verify(&pk, &msg, &sig));
    assert!(!lean::sphincs::verify(&pk, &[2; lean::MESSAGE_LEN], &sig));
    show("leanSPHINCS", pk.len(), sig.len());
}

/// The public key comes first. A regular key wears out after 2^21 signatures.
fn bonsai() {
    let (pk, sk) = bonsai::keygen(bonsai::REGULAR, &fresh(bonsai::SECRET_LEN), &fresh(bonsai::SEED_LEN)).expect("wrong length");
    let sig = bonsai::sign(&sk, b"message", b"").expect("bad key or context");
    assert!(bonsai::verify(&pk, b"message", b"", &sig));
    assert!(!bonsai::verify(&pk, b"another", b"", &sig));
    show("Bonsai", pk.len(), sig.len());
}

// Signatures with state. Store the new state durably BEFORE the signature
// leaves the machine, and never go back to an old one, not even from a backup.

fn lms() {
    let tree = lms::lms_params(lms::LMS_SHA256_M32_H5).unwrap();
    let ots = lms::ots_params(lms::LMOTS_SHA256_N32_W8).unwrap();
    let (id, seed) = (fresh(lms::ID_LEN), fresh(32));
    let pk = lms::lms_keygen(&tree, &ots, &id, &seed).expect("wrong length");
    let leaf = 0;
    let (sig, next_leaf) = lms::lms_sign(&tree, &ots, &id, &seed, leaf, b"message").expect("key used up");
    assert_eq!(next_leaf, 1); // store this, then send `sig`
    assert!(lms::lms_verify(&pk, b"message", &sig));
    assert!(!lms::lms_verify(&pk, b"another", &sig));
    show("LMS, SHA-256, height 5, W8", pk.len(), sig.len());
}

/// Two levels of height 5, so 1,024 signatures.
fn hss() {
    let trees = [lms::lms_params(lms::LMS_SHA256_M32_H5).unwrap(); 2];
    let ots = [lms::ots_params(lms::LMOTS_SHA256_N32_W8).unwrap(); 2];
    let (id, seed) = (fresh(lms::ID_LEN), fresh(32));
    let pk = lms::hss_keygen(&trees, &ots, &id, &seed).expect("wrong length");
    let state = lms::hss_first_state();
    let (sig, next_state) = lms::hss_sign(&trees, &ots, &id, &seed, &state, b"message").expect("key used up");
    assert_ne!(state, next_state); // store this, then send `sig`
    assert!(lms::hss_verify(&pk, b"message", &sig));
    assert!(!lms::hss_verify(&pk, b"another", &sig));
    show("HSS, two levels", pk.len(), sig.len());
}

/// OID 1 is XMSS-SHA2_10_256. The state is inside the secret key.
fn xmss() {
    let p = xmss::xmss_params(1).unwrap();
    let (pk, sk) = xmss::xmss_keygen(1, &fresh(p.seed_len())).expect("wrong length");
    let (sig, next_sk) = xmss::xmss_sign(&sk, b"message").expect("key used up");
    assert_ne!(sk, next_sk); // replace `sk` with this, then send `sig`
    assert!(xmss::xmss_verify(&pk, b"message", &sig));
    assert!(!xmss::xmss_verify(&pk, b"another", &sig));
    show("XMSS-SHA2_10_256", pk.len(), sig.len());
}

/// Each slot signs one message of 40 bytes, ever. This key has slots 100 to 107.
fn leanxmss() {
    let key = lean::xmss::keygen(&fresh(lean::SEED_LEN), 100, 107).expect("bad range");
    let pk = lean::xmss::public_key(&key);
    let (slot, msg) = (100, [1; lean::MESSAGE_LEN]);
    let sig = lean::xmss::sign(&key, slot, &msg).expect("slot outside the key"); // first store that 100 is used
    assert!(lean::xmss::verify(&pk, &msg, &sig) && lean::xmss::leaf_of(&sig) == Some(slot));
    show("leanXMSS", pk.len(), sig.len());
}

/// The secret key comes first. Without a counter, the signature is longer but
/// needs no state: do that whenever the counter is in doubt.
fn shrincs() {
    let (sk, pk) = shrincs::shrincs_keygen(&fresh(shrincs::SEED_LEN), shrincs::UNBALANCED, 20).expect("bad shape");
    let (sig, next) = shrincs::shrincs_sign(b"message", b"", &sk, Some(0), None).expect("bad key or context");
    assert_eq!(next, Some(1)); // store this, then send `sig`
    assert!(shrincs::shrincs_verify(b"message", &sig, b"", &pk));
    assert!(!shrincs::shrincs_verify(b"another", &sig, b"", &pk));
    show("SHRINCS, with state", pk.len(), sig.len());
    let (sig, _) = shrincs::shrincs_sign(b"message", b"", &sk, None, Some(&fresh(16))).expect("bad key or context");
    assert!(shrincs::shrincs_verify(b"message", &sig, b"", &pk));
    show("SHRINCS, without state", pk.len(), sig.len());
}

// One-time signatures of a 32-byte digest. With two signatures from one key,
// anyone can forge.

fn winternitz() {
    let (seed, digest) = (fresh32(), [1; 32]);
    let pk = winternitz::public_key(&seed);
    let salt = winternitz::find_salt(&pk, &digest, &fresh(winternitz::SALT_LEN)).expect("no salt");
    let sig = winternitz::sign(&seed, &digest, &salt).expect("wrong salt");
    assert!(winternitz::verify(&pk, &digest, &sig));
    assert!(!winternitz::verify(&pk, &[2; 32], &sig));
    show("Winternitz", pk.len(), sig.len());
}

fn wotsc() {
    let (sk, digest) = (fresh(wotsc::SK_LEN), [1; 32]);
    let pk = wotsc::wotsc_pubkey(&sk).expect("wrong length");
    let sig = wotsc::wotsc_sign(&digest, &sk).expect("wrong length");
    assert!(wotsc::wotsc_verify(&digest, &sig, &pk));
    assert!(!wotsc::wotsc_verify(&[2; 32], &sig, &pk));
    show("WOTS+C", pk.len(), sig.len());
}

fn lamport() {
    let k = lamport::derive(&fresh32(), b"key 0"); // a new path for each key
    let (pk, digest) = (lamport::public_key(&k), [1; 32]);
    let sig = lamport::sign(&k, &digest);
    assert!(lamport::verify(&pk, &digest, &sig));
    assert!(!lamport::verify(&pk, &[2; 32], &sig));
    show("Lamport", pk.len(), sig.len());
}

fn main() {
    let all: [(&str, fn()); 24] = [
        ("mlkem", mlkem), ("hybrid", hybrid), ("ssh", ssh), ("xwing", xwing), ("x25519", x25519), ("hqc", hqc),
        ("frodo", frodo), ("ntru", ntru), ("ntruprime", ntruprime), ("mldsa", mldsa), ("slhdsa", slhdsa),
        ("falcon", falcon), ("uov", uov), ("raccoong", raccoong), ("leansphincs", leansphincs), ("bonsai", bonsai),
        ("lms", lms), ("hss", hss), ("xmss", xmss), ("leanxmss", leanxmss), ("shrincs", shrincs),
        ("winternitz", winternitz), ("wotsc", wotsc), ("lamport", lamport),
    ];
    let wanted = std::env::args().nth(1);
    let mut ran = 0;
    for (name, run) in all {
        if wanted.as_deref().is_none_or(|w| w == name) {
            run();
            ran += 1;
        }
    }
    if ran == 0 {
        eprintln!("no such example; they are: {}", all.map(|(name, _)| name).join(", "));
        std::process::exit(1);
    }
}
