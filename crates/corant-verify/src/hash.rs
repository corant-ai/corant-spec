//! Canonical, domain-separated hashing used by claim addresses and the trust-root digest.
//! Byte layout matches the production encoder: a one-byte domain length, the domain, then
//! typed, length-prefixed fields. SHA-256 is the digest.

use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

const TAG_BYTES: u8 = 0x01;
const TAG_STR: u8 = 0x02;
const TAG_U64: u8 = 0x03;
const TAG_DIGEST: u8 = 0x05;
const TAG_SOME: u8 = 0x06;
const TAG_NONE: u8 = 0x07;
const TAG_SEQ: u8 = 0x08;

pub struct CanonicalHasher {
    inner: Sha256,
}

impl CanonicalHasher {
    pub fn new(domain: &str) -> Self {
        let mut inner = Sha256::new();
        inner.update([domain.len() as u8]);
        inner.update(domain.as_bytes());
        Self { inner }
    }

    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.inner.update([TAG_BYTES]);
        self.inner.update((b.len() as u64).to_be_bytes());
        self.inner.update(b);
        self
    }

    pub fn str(&mut self, s: &str) -> &mut Self {
        self.inner.update([TAG_STR]);
        self.inner.update((s.len() as u64).to_be_bytes());
        self.inner.update(s.as_bytes());
        self
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.inner.update([TAG_U64]);
        self.inner.update(v.to_be_bytes());
        self
    }

    pub fn digest(&mut self, d: &Hash) -> &mut Self {
        self.inner.update([TAG_DIGEST]);
        self.inner.update(d);
        self
    }

    pub fn opt_digest(&mut self, d: &Option<Hash>) -> &mut Self {
        match d {
            Some(x) => {
                self.inner.update([TAG_SOME]);
                self.digest(x);
            }
            None => {
                self.inner.update([TAG_NONE]);
            }
        }
        self
    }

    pub fn digest_seq(&mut self, ds: &[Hash]) -> &mut Self {
        self.inner.update([TAG_SEQ]);
        self.inner.update((ds.len() as u64).to_be_bytes());
        for d in ds {
            self.inner.update(d);
        }
        self
    }

    pub fn str_seq(&mut self, ss: &[&str]) -> &mut Self {
        self.inner.update([TAG_SEQ]);
        self.inner.update((ss.len() as u64).to_be_bytes());
        for s in ss {
            self.inner.update((s.len() as u64).to_be_bytes());
            self.inner.update(s.as_bytes());
        }
        self
    }

    pub fn finish(self) -> Hash {
        self.inner.finalize().into()
    }
}

pub fn hash_bytes(domain: &str, b: &[u8]) -> Hash {
    let mut h = CanonicalHasher::new(domain);
    h.bytes(b);
    h.finish()
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((b & 0xf) as u32, 16).unwrap());
    }
    s
}

pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let hi = hex_val(b[i])?;
        let lo = hex_val(b[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

pub fn decode_hex32(s: &str) -> Option<Hash> {
    let v = decode_hex(s)?;
    v.try_into().ok()
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}
