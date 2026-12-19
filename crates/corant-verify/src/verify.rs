//! Offline checks over a proof bundle: signatures, trust root, lineage, clearance, approvals.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::claim::{unseal_fields, Claim, ClaimState};
use crate::hash::{decode_hex, decode_hex32, hash_bytes, hex};
use crate::manifest::Manifest;

pub const BUNDLE_FORMAT: &str = "corant-proof-bundle v1";

#[derive(Debug, Deserialize)]
struct BundleFile {
    format: String,
    manifest: String,
    #[serde(default)]
    manifest_digest: Option<String>,
    claims: Vec<ClaimFile>,
    #[serde(default)]
    clearances: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    reader: Option<ReaderFile>,
}

#[derive(Debug, Deserialize)]
struct ReaderFile {
    aid: String,
    clearance: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ClaimFile {
    entity: String,
    attr: String,
    rel: String,
    seq: u64,
    author: String,
    author_pubkey: String,
    enc_payload: String,
    #[serde(default)]
    label: Vec<String>,
    #[serde(default)]
    predecessor_hashes: Vec<String>,
    lineage_commit: String,
    #[serde(default)]
    lineage_opening: Option<String>,
    confidence: u32,
    #[serde(default)]
    retracts: Option<String>,
    #[serde(default = "direct")]
    state: String,
    #[serde(default)]
    approves: Option<String>,
    sig: String,
    content_id: String,
}

fn direct() -> String {
    "direct".into()
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Report {
    pub ok: bool,
    pub format: String,
    pub manifest_digest: String,
    pub claims: usize,
    pub signatures_ok: usize,
    pub approvals: usize,
    pub readable: usize,
    pub failures: Vec<String>,
}

impl Report {
    pub fn render(&self) -> String {
        let mut out = String::new();
        if self.ok {
            out.push_str("PASS ");
        } else {
            out.push_str("FAIL ");
        }
        out.push_str(&self.format);
        out.push('\n');
        out.push_str(&format!("manifest digest: {}\n", self.manifest_digest));
        out.push_str(&format!(
            "claims: {}  signatures: {}  approvals: {}  readable: {}\n",
            self.claims, self.signatures_ok, self.approvals, self.readable
        ));
        for f in &self.failures {
            out.push_str(" - ");
            out.push_str(f);
            out.push('\n');
        }
        out
    }
}

pub fn verify_bundle_path(path: &Path) -> Report {
    match fs::read_to_string(path) {
        Ok(text) => verify_bundle_text(&text),
        Err(e) => Report {
            ok: false,
            format: BUNDLE_FORMAT.into(),
            manifest_digest: String::new(),
            claims: 0,
            signatures_ok: 0,
            approvals: 0,
            readable: 0,
            failures: vec![format!("cannot read {}: {e}", path.display())],
        },
    }
}

pub fn verify_bundle_text(text: &str) -> Report {
    let mut failures = Vec::new();
    let bundle: BundleFile = match serde_json::from_str(text) {
        Ok(b) => b,
        Err(e) => {
            return fail(vec![format!("bundle is not valid JSON: {e}")]);
        }
    };
    if bundle.format != BUNDLE_FORMAT {
        failures.push(format!("unsupported format {:?}", bundle.format));
    }
    let manifest = match Manifest::parse(&bundle.manifest) {
        Ok(m) => m,
        Err(e) => return fail(vec![e]),
    };
    let digest = manifest.digest_hex();
    if let Some(stated) = &bundle.manifest_digest {
        if stated != &digest {
            failures.push("manifest digest does not match the trust root".into());
        }
    }

    let mut claims = Vec::new();
    for (i, raw) in bundle.claims.iter().enumerate() {
        match decode_claim(raw) {
            Ok(c) => claims.push(c),
            Err(e) => failures.push(format!("claim {i}: {e}")),
        }
    }

    let mut by_id: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    let mut signatures_ok = 0usize;
    for (i, c) in claims.iter().enumerate() {
        let id = c.content_id();
        let stated = decode_hex32(&bundle.claims[i].content_id);
        if stated != Some(id) {
            failures.push(format!(
                "claim {i} ({}): content address does not match the signed fields",
                bundle.claims[i].author
            ));
        }
        if by_id.insert(id, i).is_some() {
            failures.push(format!("claim {i}: duplicate content address {}", hex(&id)));
        }
        if !label_canonical(&c.label) {
            failures.push(format!("claim {i}: clearance label is not sorted and unique"));
        }
        match manifest.pubkey_of(&c.author) {
            Some(pk) if pk == c.author_pubkey => {}
            Some(_) => failures.push(format!(
                "claim {i}: signing key is not the trust-root key for {}",
                c.author
            )),
            None => failures.push(format!("claim {i}: author {} is not in the trust root", c.author)),
        }
        if manifest.is_revoked(&c.author, &c.author_pubkey) {
            failures.push(format!(
                "claim {i}: key for {} is revoked at epoch {}",
                c.author, manifest.epoch
            ));
        }
        if c.verify_sig() {
            signatures_ok += 1;
        } else {
            failures.push(format!("claim {i}: signature does not verify"));
        }
        if c.lineage_commit == [0u8; 32] {
            failures.push(format!("claim {i}: lineage commitment is missing"));
        }
        if let Some(opening) = &bundle.claims[i].lineage_opening {
            if hash_bytes("lineage", opening.as_bytes()) != c.lineage_commit {
                failures.push(format!("claim {i}: lineage opening does not match the commitment"));
            }
        }
        if manifest.is_agent(&c.author) && manifest.sponsor_at(&c.author, manifest.epoch).is_none() {
            failures.push(format!("claim {i}: agent {} has no sponsor", c.author));
        }
    }

    // Lineage: every predecessor is present, the citer's label covers the parent's label,
    // and the graph has no cycle.
    for (i, c) in claims.iter().enumerate() {
        for pred in &c.predecessor_hashes {
            match by_id.get(pred) {
                None => failures.push(format!(
                    "claim {i}: predecessor {} is not in the bundle",
                    hex(pred)
                )),
                Some(&j) => {
                    if !dominates(&c.label, &claims[j].label) {
                        failures.push(format!(
                            "claim {i}: predecessor {} is above this claim's clearance label",
                            hex(pred)
                        ));
                    }
                }
            }
        }
        if let Some(target) = &c.retracts {
            match by_id.get(target) {
                None => failures.push(format!(
                    "claim {i}: retraction target {} is not in the bundle",
                    hex(target)
                )),
                Some(&j) => {
                    if !dominates(&c.label, &claims[j].label) {
                        failures.push(format!("claim {i}: retraction label does not cover the target"));
                    }
                    if let Some(clearance) = bundle.clearances.get(&c.author) {
                        if !dominates(clearance, &claims[j].label) {
                            failures.push(format!(
                                "claim {i}: {} is not cleared to retract that record",
                                c.author
                            ));
                        }
                    } else {
                        failures.push(format!(
                            "claim {i}: retraction by {} has no clearance entry",
                            c.author
                        ));
                    }
                }
            }
        }
    }
    if has_cycle(&claims, &by_id) {
        failures.push("lineage graph contains a cycle".into());
    }

    let mut approvals = 0usize;
    let mut approved: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    for (i, c) in claims.iter().enumerate() {
        let Some(pid) = c.approves else { continue };
        approvals += 1;
        if c.state == ClaimState::Proposed || c.retracts.is_some() {
            failures.push(format!("claim {i}: approval record is malformed"));
        }
        if unseal_fields(&c.enc_payload).is_none_or(|fields| !fields.is_empty()) {
            failures.push(format!("claim {i}: approval payload is not the empty field map"));
        }
        if claims.iter().any(|other| other.retracts == Some(pid)) {
            failures.push(format!(
                "claim {i}: proposal {} was retracted",
                hex(&pid)
            ));
        }
        if claims
            .iter()
            .any(|other| other.retracts == Some(c.content_id()))
        {
            failures.push(format!("claim {i}: approval was retracted"));
        }
        let Some(&j) = by_id.get(&pid) else {
            failures.push(format!("claim {i}: approved proposal {} is missing", hex(&pid)));
            continue;
        };
        let p = &claims[j];
        if p.state != ClaimState::Proposed {
            failures.push(format!("claim {i}: {} is not a proposal", hex(&pid)));
        }
        if c.entity != p.entity || c.attr != p.attr || c.rel != p.rel {
            failures.push(format!("claim {i}: approval is not on the proposal's coordinate"));
        }
        if !dominates(&c.label, &p.label) {
            failures.push(format!("claim {i}: approval label does not cover the proposal"));
        }
        if let Some(clearance) = bundle.clearances.get(&c.author) {
            if !dominates(clearance, &p.label) {
                failures.push(format!(
                    "claim {i}: approver {} is not cleared to read the proposal",
                    c.author
                ));
            }
        } else {
            failures.push(format!(
                "claim {i}: approver {} has no clearance entry",
                c.author
            ));
        }
        // The bundle carries one trust-root epoch. Admission also compares the proposer's
        // chain at the proposal's admission epoch; that stamp is not a signed claim field.
        let proposer = manifest.chain(&p.author, manifest.epoch);
        let approver = manifest.chain(&c.author, manifest.epoch);
        if approver.iter().any(|a| proposer.iter().any(|p| p == a)) {
            failures.push(format!(
                "claim {i}: approver {} shares a sponsor chain with {}",
                c.author, p.author
            ));
        }
        if approved.insert(pid, i).is_some() {
            failures.push(format!("proposal {} has more than one approval", hex(&pid)));
        }
    }
    for (i, c) in claims.iter().enumerate() {
        if c.state == ClaimState::Proposed && c.retracts.is_some() {
            failures.push(format!("claim {i}: a proposal cannot also be a retraction"));
        }
        if c.state == ClaimState::Proposed && !approved.contains_key(&c.content_id()) {
            failures.push(format!(
                "claim {i}: proposal {} has no co-sign",
                hex(&c.content_id())
            ));
        }
    }

    let mut readable = claims.len();
    if let Some(reader) = &bundle.reader {
        if !label_canonical(&reader.clearance) {
            failures.push("reader clearance label is not sorted and unique".into());
        }
        readable = 0;
        for (i, c) in claims.iter().enumerate() {
            if dominates(&reader.clearance, &c.label) {
                readable += 1;
            } else {
                failures.push(format!(
                    "claim {i}: reader {} is not cleared to read this record",
                    reader.aid
                ));
            }
        }
    }

    Report {
        ok: failures.is_empty(),
        format: bundle.format,
        manifest_digest: digest,
        claims: claims.len(),
        signatures_ok,
        approvals,
        readable,
        failures,
    }
}

fn decode_claim(raw: &ClaimFile) -> Result<Claim, String> {
    let author_pubkey = decode_hex32(&raw.author_pubkey).ok_or("author_pubkey must be 64 hex chars")?;
    let enc_payload = decode_hex(&raw.enc_payload).ok_or("enc_payload must be hex")?;
    let lineage_commit = decode_hex32(&raw.lineage_commit).ok_or("lineage_commit must be 64 hex chars")?;
    let mut preds = Vec::new();
    for p in &raw.predecessor_hashes {
        preds.push(decode_hex32(p).ok_or("predecessor hash must be 64 hex chars")?);
    }
    let retracts = match &raw.retracts {
        Some(s) => Some(decode_hex32(s).ok_or("retracts must be 64 hex chars")?),
        None => None,
    };
    let approves = match &raw.approves {
        Some(s) => Some(decode_hex32(s).ok_or("approves must be 64 hex chars")?),
        None => None,
    };
    let sig_bytes = decode_hex(&raw.sig).ok_or("sig must be hex")?;
    let sig: [u8; 64] = sig_bytes.try_into().map_err(|_| "sig must be 128 hex chars")?;
    let state = match raw.state.as_str() {
        "direct" => ClaimState::Direct,
        "proposed" => ClaimState::Proposed,
        other => return Err(format!("unknown state {other:?}")),
    };
    Ok(Claim {
        entity: raw.entity.clone(),
        attr: raw.attr.clone(),
        rel: raw.rel.clone(),
        seq: raw.seq,
        author: raw.author.clone(),
        author_pubkey,
        enc_payload,
        label: raw.label.clone(),
        predecessor_hashes: preds,
        lineage_commit,
        confidence: raw.confidence,
        retracts,
        state,
        approves,
        sig,
    })
}

fn label_canonical(label: &[String]) -> bool {
    label.windows(2).all(|w| w[0] < w[1])
}

/// `clearance` may read `label` when every compartment of `label` is in `clearance`.
fn dominates(clearance: &[String], label: &[String]) -> bool {
    label.iter().all(|c| clearance.iter().any(|x| x == c))
}

fn has_cycle(claims: &[Claim], by_id: &BTreeMap<[u8; 32], usize>) -> bool {
    let n = claims.len();
    let mut state = vec![0u8; n];
    fn visit(
        i: usize,
        claims: &[Claim],
        by_id: &BTreeMap<[u8; 32], usize>,
        state: &mut [u8],
    ) -> bool {
        if state[i] == 1 {
            return true;
        }
        if state[i] == 2 {
            return false;
        }
        state[i] = 1;
        for pred in &claims[i].predecessor_hashes {
            if let Some(&j) = by_id.get(pred) {
                if visit(j, claims, by_id, state) {
                    return true;
                }
            }
        }
        state[i] = 2;
        false
    }
    (0..n).any(|i| visit(i, claims, by_id, &mut state))
}

fn fail(failures: Vec<String>) -> Report {
    Report {
        ok: false,
        format: BUNDLE_FORMAT.into(),
        manifest_digest: String::new(),
        claims: 0,
        signatures_ok: 0,
        approvals: 0,
        readable: 0,
        failures,
    }
}
