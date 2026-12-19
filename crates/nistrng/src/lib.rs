// The random generator behind NIST's known-answer files: CTR_DRBG with AES-256
// and no derivation function (SP 800-90A), as in the `rng.c` that NIST gave to
// submitters. It is for tests, and for raccoong, which defines its keys by it.
// What a call returns depends on how the bytes before it were split into
// calls, so a caller has to ask for the same pieces as the reference
// implementation.

use aes::Aes;

pub struct Drbg {
    key: [u8; 32],
    v: [u8; 16],
}

impl Drbg {
    /// `seed` is the 48-byte `seed` field of a test case.
    pub fn new(seed: &[u8]) -> Drbg {
        if seed.len() != 48 {
            panic!("a seed has 48 bytes");
        }
        let mut d = Drbg { key: [0u8; 32], v: [0u8; 16] };
        d.update(seed);
        d
    }

    fn next_block(&mut self, aes: &Aes) -> [u8; 16] {
        // The counter can be secret, so the carry goes through all of it.
        let mut carry = 1u32;
        let mut i = 16;
        while i > 0 {
            i -= 1;
            let x = self.v[i] as u32 + carry;
            self.v[i] = x as u8;
            carry = x >> 8;
        }
        aes.encrypt(&self.v)
    }

    /// `data` is empty or 48 bytes long.
    fn update(&mut self, data: &[u8]) {
        let aes = Aes::new(&self.key);
        let mut t = [0u8; 48];
        let mut i = 0;
        while i < 3 {
            let b = self.next_block(&aes);
            let mut j = 0;
            while j < 16 {
                t[16 * i + j] = b[j];
                j += 1;
            }
            i += 1;
        }
        i = 0;
        while i < data.len() {
            t[i] ^= data[i];
            i += 1;
        }
        i = 0;
        while i < 32 {
            self.key[i] = t[i];
            i += 1;
        }
        while i < 48 {
            self.v[i - 32] = t[i];
            i += 1;
        }
    }

    /// One call of `randombytes` for n bytes.
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let aes = Aes::new(&self.key);
        let mut out = Vec::new();
        while out.len() < n {
            let b = self.next_block(&aes);
            let mut j = 0;
            while j < 16 && out.len() < n {
                out.push(b[j]);
                j += 1;
            }
        }
        self.update(&[]);
        out
    }

    /// `calls` calls of `randombytes` for `each` bytes, joined.
    pub fn pieces(&mut self, calls: usize, each: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < calls {
            let part = self.bytes(each);
            let mut j = 0;
            while j < each {
                out.push(part[j]);
                j += 1;
            }
            i += 1;
        }
        out
    }
}
