//! Claim record: content address, payload seal, and Ed25519 signature over the address.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::hash::{hex, CanonicalHasher, Hash};

pub const CONFIDENCE_ONE: u32 = 1_000_000;
pub const PLACEHOLDER_SEAL_PREFIX: &[u8] = b"enc:";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimState {
    Direct,
    Proposed,
}

#[derive(Clone, Debug)]
pub struct Claim {
    pub entity: String,
    pub attr: String,
    pub rel: String,
    pub seq: u64,
    pub author: String,
    pub author_pubkey: [u8; 32],
    pub enc_payload: Vec<u8>,
    pub label: Vec<String>,
    pub predecessor_hashes: Vec<Hash>,
    pub lineage_commit: Hash,
    pub confidence: u32,
    pub retracts: Option<Hash>,
    pub state: ClaimState,
    pub approves: Option<Hash>,
    pub sig: [u8; 64],
}

impl Claim {
    pub fn content_id(&self) -> Hash {
        content_id(self)
    }

    pub fn verify_sig(&self) -> bool {
        let Ok(vk) = VerifyingKey::from_bytes(&self.author_pubkey) else {
            return false;
        };
        let sig = Signature::from_bytes(&self.sig);
        vk.verify(&self.content_id(), &sig).is_ok()
    }
}

pub fn content_id(c: &Claim) -> Hash {
    let mut label = c.label.clone();
    label.sort();
    label.dedup();
    let label_refs: Vec<&str> = label.iter().map(String::as_str).collect();
    let mut h = CanonicalHasher::new("claim-id");
    h.str(&c.entity)
        .str(&c.attr)
        .str(&c.rel)
        .u64(c.seq)
        .str(&c.author)
        .bytes(&c.author_pubkey)
        .bytes(&c.enc_payload)
        .str_seq(&label_refs)
        .digest_seq(&c.predecessor_hashes)
        .digest(&c.lineage_commit)
        .u64(c.confidence as u64)
        .opt_digest(&c.retracts);
    if c.state == ClaimState::Proposed {
        h.str("state").str("proposed");
    }
    if let Some(p) = &c.approves {
        h.str("approves").digest(p);
    }
    h.finish()
}

/// Decode a public field-map payload. `None` unless the bytes are the canonical encoding:
/// placeholder prefix, tag 0x04, strictly increasing keys, and no trailing bytes.
pub fn unseal_fields(enc_payload: &[u8]) -> Option<BTreeMap<String, String>> {
    let body = enc_payload.strip_prefix(PLACEHOLDER_SEAL_PREFIX)?;
    let (&tag, mut rest) = body.split_first()?;
    if tag != 0x04 || rest.len() < 4 {
        return None;
    }
    let count = u32::from_be_bytes(rest[0..4].try_into().ok()?) as usize;
    rest = &rest[4..];
    let mut map = BTreeMap::new();
    let mut prev: Option<String> = None;
    for _ in 0..count {
        let k = take_str(&mut rest)?;
        let v = take_str(&mut rest)?;
        if prev.as_deref().is_some_and(|p| p >= k.as_str()) {
            return None;
        }
        prev = Some(k.clone());
        map.insert(k, v);
    }
    rest.is_empty().then_some(map)
}

fn take_str(rest: &mut &[u8]) -> Option<String> {
    if rest.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes(rest[0..4].try_into().ok()?) as usize;
    if rest.len() < 4 + len {
        return None;
    }
    let s = std::str::from_utf8(&rest[4..4 + len]).ok()?.to_string();
    *rest = &rest[4 + len..];
    Some(s)
}

/// Canonical field-map payload, sealed with the public placeholder prefix the production
/// writer uses for non-confidential claims.
pub fn seal_fields(fields: &BTreeMap<String, String>) -> Vec<u8> {
    let mut out = Vec::from(PLACEHOLDER_SEAL_PREFIX);
    out.push(0x04);
    out.extend_from_slice(&(fields.len() as u32).to_be_bytes());
    for (k, v) in fields {
        out.extend_from_slice(&(k.len() as u32).to_be_bytes());
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(&(v.len() as u32).to_be_bytes());
        out.extend_from_slice(v.as_bytes());
    }
    out
}

pub fn sign_claim(mut claim: Claim, seed: &[u8; 32]) -> Claim {
    let sk = SigningKey::from_bytes(seed);
    claim.author_pubkey = sk.verifying_key().to_bytes();
    let id = claim.content_id();
    claim.sig = sk.sign(&id).to_bytes();
    claim
}

pub fn id_hex(c: &Claim) -> String {
    hex(&c.content_id())
}
