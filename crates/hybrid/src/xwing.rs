// X-Wing (draft-connolly-cfrg-xwing-kem, commit 984c2f7): ML-KEM-768 and
// X25519 as one KEM.
//
//   pk = ML-KEM-768 public key || X25519 public key
//   ct = ML-KEM-768 ciphertext || X25519 public key of the sender
//
// X-Wing accepts an X25519 secret of zero, since its hash covers the keys
// too, and so do we.

use super::{append, take32};

pub const PK_LEN: usize = 1216;
pub const CT_LEN: usize = 1120;
const CT_MLKEM: usize = 1088;
const PK_MLKEM: usize = 1184;

/// ek, dk, the X25519 secret and its public key.
fn expand(seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>, [u8; 32], [u8; 32]) {
    let mut bytes = [0u8; 96];
    sha3::shake256(seed, &mut bytes);
    let (ek, dk) = mlkem::keygen(&mlkem::MLKEM768, &take32(&bytes, 0), &take32(&bytes, 32));
    let x_secret = take32(&bytes, 64);
    let x_public = x25519::public_key(&x_secret);
    (ek, dk, x_secret, x_public)
}

fn combine(kem: &[u8; 32], dh: &[u8; 32], x_ct: &[u8; 32], x_pk: &[u8; 32]) -> [u8; 32] {
    let mut all = Vec::new();
    append(&mut all, kem);
    append(&mut all, dh);
    append(&mut all, x_ct);
    append(&mut all, x_pk);
    // The label is a drawing of an X-wing: \.//^\
    append(&mut all, &[0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]);
    sha3::sha3_256(&all)
}

/// The public key of a secret key, which is 32 random bytes.
pub fn public_key(sk: &[u8; 32]) -> Vec<u8> {
    let (ek, _, _, x_public) = expand(sk);
    let mut pk = ek;
    append(&mut pk, &x_public);
    pk
}

/// Encapsulation with 64 fresh random bytes. Returns the ciphertext and the
/// shared secret, or None if a length is wrong or `pk` holds a bad ML-KEM key.
pub fn encaps(pk: &[u8], rand: &[u8]) -> Option<(Vec<u8>, [u8; 32])> {
    if pk.len() != PK_LEN || rand.len() != 64 {
        return None;
    }
    let x_pk = take32(pk, PK_MLKEM);
    let x_secret = take32(rand, 32);
    let x_ct = x25519::public_key(&x_secret);
    let dh = x25519::x25519(&x_secret, &x_pk);
    let (c, kem) = mlkem::encaps(&mlkem::MLKEM768, &pk[..PK_MLKEM], &take32(rand, 0))?;
    let mut ct = c;
    append(&mut ct, &x_ct);
    Some((ct, combine(&kem, &dh, &x_ct, &x_pk)))
}

/// Decapsulation. None only if the length is wrong.
pub fn decaps(sk: &[u8; 32], ct: &[u8]) -> Option<[u8; 32]> {
    if ct.len() != CT_LEN {
        return None;
    }
    let (_, dk, x_secret, x_pk) = expand(sk);
    let x_ct = take32(ct, CT_MLKEM);
    let dh = x25519::x25519(&x_secret, &x_ct);
    let kem = mlkem::decaps(&mlkem::MLKEM768, &dk, &ct[..CT_MLKEM])?;
    Some(combine(&kem, &dh, &x_ct, &x_pk))
}
