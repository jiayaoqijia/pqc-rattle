// Makes test vectors for Kaspa's WOTS+C with the code of its pull request.
// tools/wotsc.py builds this next to that code and runs it.
//
// usage: wotsc_reference stored
//        wotsc_reference <seed> <keys>

#[path = "../benches/support/wots_c.rs"]
mod signer;
#[allow(dead_code)]
#[path = "opcodes/wots_c.rs"]
mod wots_c;

struct Random(blake3::OutputReader);

impl Random {
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        self.0.fill(&mut out);
        out
    }

    fn array(&mut self) -> [u8; 32] {
        self.bytes(32).try_into().unwrap()
    }

    fn below(&mut self, limit: usize) -> usize {
        u64::from_le_bytes(self.bytes(8).try_into().unwrap()) as usize % limit
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What the opcode says. It refuses inputs of the wrong length like this.
fn verdict(msg: &[u8], pk: &[u8], sig: &[u8]) -> bool {
    let (Ok(msg), Ok(pk), Ok(sig)) = (msg.try_into(), pk.try_into(), sig.try_into()) else {
        return false;
    };
    wots_c::verify(msg, pk, sig)
}

fn verify(msg: &[u8], pk: &[u8], sig: &[u8], want: Option<bool>) {
    let pass = verdict(msg, pk, sig);
    assert!(want.is_none_or(|w| w == pass));
    println!("op = verify\nmsg = {}\npk = {}\nsig = {}\npass = {}\n", hex(msg), hex(pk), hex(sig), pass as u8);
}

struct Key {
    seed: [u8; 32],
    starts: Vec<[u8; 32]>,
    pk: [u8; 32],
}

/// The parts of a key of the pull request's benchmark, whose fields are
/// private. A mistake here would give another public key or signature.
fn parts(nonce: u32, input: u8) -> Key {
    let mut master = [0; 32];
    master[..4].copy_from_slice(&nonce.to_le_bytes());
    master[4] = input;
    let start = |i| {
        let label = [b"WotsCBenchmarkChainStart".as_slice(), &[i as u8]].concat();
        *blake3::keyed_hash(&master, &label).as_bytes()
    };
    Key {
        seed: *blake3::keyed_hash(&master, b"WotsCBenchmarkPublicSeed").as_bytes(),
        starts: (0..wots_c::CHAINS).map(start).collect(),
        pk: signer::WotsKey::new(nonce, input).public_key,
    }
}

/// Prints a signature of the benchmark's signer. `damage` is a list of positions
/// and bits to flip there.
fn sign(nonce: u32, input: u8, msg: &[u8; 32], damage: &[(usize, u8)]) -> Vec<u8> {
    let key = parts(nonce, input);
    let sig = signer::WotsKey::new(nonce, input).sign(msg);
    assert!(verdict(msg, &key.pk, &sig));
    let mut bad = String::new();
    for &(at, bits) in damage {
        let mut other = sig.clone();
        other[at] ^= bits;
        assert!(!verdict(msg, &key.pk, &other));
        bad += &hex(&[(at >> 8) as u8, at as u8, bits]);
    }
    let sk = [key.seed.as_slice(), key.starts.as_flattened()].concat();
    println!("op = sign\nsk = {}\nmsg = {}\npk = {}\nsig = {}\nbad = {bad}\n", hex(&sk), hex(msg), hex(&key.pk), hex(&sig));
    sig
}

/// A signature that uses a random counter. Its digits have the right sum if
/// `good`, and otherwise nothing but the sum is wrong: the chain values fit
/// the digits.
fn other_counter(x: &mut Random, nonce: u32, input: u8, msg: &[u8; 32], good: bool) -> ([u8; 32], Vec<u8>) {
    let key = parts(nonce, input);
    let (counter, digits) = loop {
        let counter = x.array();
        let digits: Vec<usize> = wots_c::challenge_digits(&key.seed, msg, &counter).collect();
        if (digits.iter().sum::<usize>() == wots_c::TARGET_SUM) == good {
            break (counter, digits);
        }
    };
    let mut sig = key.seed.to_vec();
    for (i, &digit) in digits.iter().enumerate() {
        sig.extend(wots_c::advance_chain(&key.seed, key.starts[i], i, 0..digit));
    }
    sig.extend(counter);
    (key.pk, sig)
}

fn stored(x: &mut Random) {
    // In the seed, the first, a middle and the last chain value, and the
    // counter.
    let damage = [(0, 1), (31, 128), (32, 1), (63, 128), (900, 4), (1664, 1), (1695, 128), (1696, 128), (1727, 1)];
    for (nonce, input) in [(0, 0), (1, 0), (1, 1), (77, 3), (u32::MAX, 255)] {
        let msg = x.array();
        sign(nonce, input, &msg, &damage);
    }
    sign(5, 0, &[0; 32], &damage);
    sign(6, 0, &[255; 32], &damage);
    for input in 0..3 {
        let msg = x.array();
        let (pk, sig) = other_counter(x, 8, input, &msg, true);
        verify(&msg, &pk, &sig, Some(true));
        let (pk, sig) = other_counter(x, 9, input, &msg, false);
        verify(&msg, &pk, &sig, Some(false));
    }
    let (msg, long) = (x.array(), x.bytes(1));
    let sig = signer::WotsKey::new(10, 0).sign(&msg);
    let pk = parts(10, 0).pk;
    verify(&msg, &pk, &[&sig, long.as_slice()].concat(), Some(false));
    verify(&msg, &pk, &sig[1..], Some(false));
    verify(&msg, &pk, &[], Some(false));
    verify(&msg, &[&pk, long.as_slice()].concat(), &sig, Some(false));
    verify(&msg, &parts(10, 1).pk, &sig, Some(false));
    verify(&[&msg, long.as_slice()].concat(), &pk, &sig, Some(false));
    verify(&[], &pk, &sig, Some(false));
}

fn random(x: &mut Random, keys: usize) {
    for _ in 0..keys {
        let (nonce, input) = (x.below(1 << 32) as u32, x.below(256) as u8);
        let msg = x.array();
        let damage: Vec<_> = (0..20).map(|_| (x.below(1728), 1 + x.below(255) as u8)).collect();
        let sig = sign(nonce, input, &msg, &damage);
        let pk = parts(nonce, input).pk;
        let (mut msg2, mut pk2) = (msg, pk);
        msg2[x.below(32)] ^= 1 << x.below(8);
        pk2[x.below(32)] ^= 1 << x.below(8);
        verify(&msg2, &pk, &sig, None);
        verify(&msg, &pk2, &sig, None);
        let cut = x.below(1728);
        verify(&msg, &pk, &sig[..cut], None);
        let extra = 1 + x.below(64);
        let extra = x.bytes(extra);
        verify(&msg, &pk, &[sig.as_slice(), &extra].concat(), None);
        let len = x.below(70);
        let any = x.bytes(len);
        verify(&any, &pk, &sig, None);
        verify(&msg, &any, &sig, None);
        for good in [true, false] {
            let (pk, sig) = other_counter(x, nonce, input, &msg, good);
            verify(&msg, &pk, &sig, None);
        }
        let any = x.bytes(1728);
        verify(&msg, &pk, &any, None);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut x = Random(blake3::Hasher::new().update(args[1].as_bytes()).finalize_xof());
    match args.get(2) {
        Some(keys) => random(&mut x, keys.parse().unwrap()),
        None => stored(&mut x),
    }
}
