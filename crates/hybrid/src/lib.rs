// Key exchanges that pair a lattice KEM with X25519, as TLS, SSH and others
// use them. An attacker has to break both halves.
//
//   Set                      Used as                         Source
//   X25519MLKEM768           TLS 1.3 group                   draft-ietf-tls-ecdhe-mlkem-05
//   X25519MLKEM1024          private group of Zakura (Zcash) zakura-core/zakura, commit 3a5ad9b
//   MLKEM768X25519_SHA256    mlkem768x25519-sha256 in SSH    RFC 10042
//   SNTRUP761X25519_SHA512   sntrup761x25519-sha512 in SSH   draft-ietf-sshm-ntruprime-ssh-06
//
// Each share is the KEM's public key or ciphertext, then the X25519 key. TLS
// takes the two secrets one after the other, the KEM's first, and SSH their
// hash. X-Wing, a KEM with a 32-byte secret key, is in xwing.rs.
//
// Like the protocols, we refuse an X25519 secret that is zero.
//
// Plain loops and fixed-size arrays only, so the file builds with both
// rustc and the Rattle Rust dialect.

pub mod xwing;

const X: usize = 32;

#[derive(Clone, Copy)]
pub struct Params {
    /// ML-KEM-768 is 0, ML-KEM-1024 is 1 and sntrup761 is 2.
    kem: u8,
    /// No hash is 0, SHA-256 is 1 and SHA-512 is 2.
    hash: u8,
}

pub const X25519MLKEM768: Params = Params { kem: 0, hash: 0 };
pub const X25519MLKEM1024: Params = Params { kem: 1, hash: 0 };
pub const MLKEM768X25519_SHA256: Params = Params { kem: 0, hash: 1 };
pub const SNTRUP761X25519_SHA512: Params = Params { kem: 2, hash: 2 };

impl Params {
    fn mlkem(&self) -> mlkem::Params {
        if self.kem == 0 {
            mlkem::MLKEM768
        } else {
            mlkem::MLKEM1024
        }
    }

    fn kem_pk_len(&self) -> usize {
        if self.kem == 2 {
            ntruprime::SNTRUP761.pk_len()
        } else {
            self.mlkem().ek_len()
        }
    }

    fn kem_ct_len(&self) -> usize {
        if self.kem == 2 {
            ntruprime::SNTRUP761.ct_len()
        } else {
            self.mlkem().ct_len()
        }
    }

    /// Bytes that the client sends.
    pub fn client_len(&self) -> usize {
        self.kem_pk_len() + X
    }

    /// Bytes that the server sends.
    pub fn server_len(&self) -> usize {
        self.kem_ct_len() + X
    }

    /// Random bytes that `respond` takes: the KEM's, then 32 for X25519.
    pub fn respond_rand_len(&self) -> usize {
        if self.kem == 2 {
            ntruprime::SNTRUP761.encaps_rand_len() + X
        } else {
            32 + X
        }
    }
}

fn append(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut i = 0;
    while i < bytes.len() {
        out.push(bytes[i]);
        i += 1;
    }
}

/// The 32 bytes of `v` that start at `at`.
fn take32(v: &[u8], at: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = v[at + i];
        i += 1;
    }
    out
}

fn combine(p: &Params, kem: &[u8], dh: &[u8]) -> Vec<u8> {
    let mut both = Vec::new();
    append(&mut both, kem);
    append(&mut both, dh);
    if p.hash == 0 {
        return both;
    }
    let mut out = Vec::new();
    if p.hash == 1 {
        append(&mut out, &sha2::sha256(&both));
    } else {
        append(&mut out, &sha2::sha512(&both));
    }
    out
}

/// The client's share, from its KEM public key and its X25519 secret, which
/// is 32 random bytes. The KEM's key pair comes from `mlkem::keygen` or
/// `ntruprime::sntrup_keygen`. Neither key may be used again.
pub fn client_share(p: &Params, kem_pk: &[u8], x_secret: &[u8; 32]) -> Option<Vec<u8>> {
    if kem_pk.len() != p.kem_pk_len() {
        return None;
    }
    let mut out = Vec::new();
    append(&mut out, kem_pk);
    append(&mut out, &x25519::public_key(x_secret));
    Some(out)
}

/// The server's side: its share and the secret, from the client's share and
/// `respond_rand_len` random bytes. None if a length is wrong, or if the
/// share holds a bad ML-KEM key or an X25519 point of small order.
pub fn respond(p: &Params, client: &[u8], rand: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if client.len() != p.client_len() || rand.len() != p.respond_rand_len() {
        return None;
    }
    let at = p.kem_pk_len();
    let x_at = rand.len() - X;
    let x_secret = take32(rand, x_at);
    let dh = x25519::agree(&x_secret, &take32(client, at))?;
    let (ct, kem) = if p.kem == 2 {
        ntruprime::encaps(&ntruprime::SNTRUP761, &client[..at], &rand[..x_at])?
    } else {
        mlkem::encaps(&p.mlkem(), &client[..at], &take32(rand, 0))?
    };
    let mut share = ct;
    append(&mut share, &x25519::public_key(&x_secret));
    Some((share, combine(p, &kem, &dh)))
}

/// The client's side: the secret, from its two secret keys and the server's
/// share. None if a length is wrong, or if the share holds an X25519 point
/// of small order. A damaged KEM ciphertext gives a secret that the server
/// does not have.
pub fn finish(p: &Params, kem_sk: &[u8], x_secret: &[u8; 32], server: &[u8]) -> Option<Vec<u8>> {
    if server.len() != p.server_len() {
        return None;
    }
    let at = p.kem_ct_len();
    let dh = x25519::agree(x_secret, &take32(server, at))?;
    let kem = if p.kem == 2 {
        ntruprime::decaps(&ntruprime::SNTRUP761, kem_sk, &server[..at])?
    } else {
        mlkem::decaps(&p.mlkem(), kem_sk, &server[..at])?
    };
    Some(combine(p, &kem, &dh))
}
