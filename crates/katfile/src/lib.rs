// Reader for the known-answer files in `vectors/`.
//
// A file is a list of records separated by blank lines. Each line of a
// record is `key = value`. Lines starting with `#` are comments. Values
// are hex strings, decimal numbers or plain words, and the test decides
// how to read each one.

pub struct Record {
    keys: Vec<Vec<u8>>,
    vals: Vec<Vec<u8>>,
}

fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn nibble(c: u8) -> u8 {
    if c >= b'0' && c <= b'9' {
        c - b'0'
    } else if c >= b'a' && c <= b'f' {
        c - b'a' + 10
    } else if c >= b'A' && c <= b'F' {
        c - b'A' + 10
    } else {
        panic!("bad hex digit")
    }
}

impl Record {
    fn find(&self, key: &str) -> usize {
        let k = key.as_bytes();
        let mut i = 0;
        while i < self.keys.len() {
            if same(&self.keys[i], k) {
                return i;
            }
            i += 1;
        }
        self.keys.len()
    }

    pub fn has(&self, key: &str) -> bool {
        self.find(key) < self.keys.len()
    }

    /// The raw bytes of a value.
    pub fn text(&self, key: &str) -> Vec<u8> {
        let at = self.find(key);
        if at == self.keys.len() {
            panic!("missing key in vector file");
        }
        let v = &self.vals[at];
        let mut out = Vec::new();
        let mut i = 0;
        while i < v.len() {
            out.push(v[i]);
            i += 1;
        }
        out
    }

    /// Whether a value is exactly this word.
    pub fn is(&self, key: &str, word: &str) -> bool {
        let v = self.text(key);
        same(&v, word.as_bytes())
    }

    /// A value read as hex.
    pub fn hex(&self, key: &str) -> Vec<u8> {
        let v = self.text(key);
        if v.len() % 2 != 0 {
            panic!("odd hex length");
        }
        let mut out = Vec::new();
        let mut i = 0;
        while i < v.len() {
            out.push(nibble(v[i]) * 16 + nibble(v[i + 1]));
            i += 2;
        }
        out
    }

    /// A value read as a decimal number.
    pub fn num(&self, key: &str) -> usize {
        let v = self.text(key);
        let mut n = 0usize;
        let mut i = 0;
        while i < v.len() {
            if v[i] < b'0' || v[i] > b'9' {
                panic!("bad number");
            }
            n = n * 10 + (v[i] - b'0') as usize;
            i += 1;
        }
        n
    }
}

pub fn parse(data: &[u8]) -> Vec<Record> {
    let mut out = Vec::new();
    let mut keys: Vec<Vec<u8>> = Vec::new();
    let mut vals: Vec<Vec<u8>> = Vec::new();
    let mut pos = 0;
    while pos <= data.len() {
        let mut end = pos;
        while end < data.len() && data[end] != b'\n' {
            end += 1;
        }
        // The line is data[pos..end].
        let mut eq = pos;
        while eq < end && data[eq] != b'=' {
            eq += 1;
        }
        if end == pos || data[pos] == b'#' {
            if end == pos && keys.len() > 0 {
                out.push(Record { keys: keys, vals: vals });
                keys = Vec::new();
                vals = Vec::new();
            }
        } else if eq < end {
            let mut k = Vec::new();
            let mut i = pos;
            while i < eq {
                if data[i] != b' ' {
                    k.push(data[i]);
                }
                i += 1;
            }
            let mut v = Vec::new();
            i = eq + 1;
            while i < end {
                if data[i] != b' ' && data[i] != b'\r' {
                    v.push(data[i]);
                }
                i += 1;
            }
            keys.push(k);
            vals.push(v);
        } else {
            panic!("bad line in vector file");
        }
        pos = end + 1;
    }
    if keys.len() > 0 {
        out.push(Record { keys: keys, vals: vals });
    }
    out
}

/// A value of `r` read as hex. If `r` doesn't have it, then that of an earlier
/// record with some changes: `like` is the number of the record, from 0,
/// `len` the length to cut it or fill it up with zeros to, and `put` replaces
/// the bytes from `at` on.
pub fn hex_like(records: &[Record], r: &Record, key: &str) -> Vec<u8> {
    if r.has(key) {
        return r.hex(key);
    }
    let old = records[r.num("like")].hex(key);
    let len = r.num("len");
    let at = r.num("at");
    let put = r.hex("put");
    let mut out = Vec::new();
    let mut i = 0;
    while i < len {
        if i >= at && i - at < put.len() {
            out.push(put[i - at]);
        } else if i < old.len() {
            out.push(old[i]);
        } else {
            out.push(0);
        }
        i += 1;
    }
    out
}

/// Reads the file named by the first command-line argument.
pub fn load_from_args() -> Vec<Record> {
    let mut args = std::env::args();
    let _program = args.next();
    let path = match args.next() {
        Some(p) => p,
        None => panic!("usage: <test> <vector file>"),
    };
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(_) => panic!("cannot read the vector file"),
    };
    parse(&data)
}

pub fn equal(a: &[u8], b: &[u8]) -> bool {
    same(a, b)
}

/// Counts passes and failures, and prints one line per failure.
pub struct Tally {
    pub passed: usize,
    pub failed: usize,
}

impl Tally {
    pub fn new() -> Tally {
        Tally { passed: 0, failed: 0 }
    }

    pub fn check(&mut self, what: &str, id: usize, ok: bool) {
        if ok {
            self.passed += 1;
        } else {
            self.failed += 1;
            println!("FAIL {} #{}", what, id);
        }
    }

    /// Prints the totals and exits with 1 if anything failed.
    pub fn finish(&self, name: &str) {
        println!("{}: {} passed, {} failed", name, self.passed, self.failed);
        if self.failed > 0 || self.passed == 0 {
            std::process::exit(1);
        }
    }
}
