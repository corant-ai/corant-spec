use std::fs;
use std::path::PathBuf;

use corant_verify::verify::{verify_bundle_text, BUNDLE_FORMAT};
use serde_json::Value;

fn sample() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/m17-3host-sample/bundle.json");
    fs::read_to_string(path).expect("sample bundle")
}

fn report(text: &str) -> corant_verify::Report {
    verify_bundle_text(text)
}

#[test]
fn sample_bundle_passes() {
    let r = report(&sample());
    assert!(r.ok, "{:?}", r.failures);
    assert_eq!(r.format, BUNDLE_FORMAT);
    assert_eq!(r.claims, 8);
    assert_eq!(r.signatures_ok, 8);
    assert_eq!(r.approvals, 3);
}

#[test]
fn tampered_fixture_fails() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/m17-3host-sample/bundle.tampered.json");
    let r = report(&fs::read_to_string(path).unwrap());
    assert!(!r.ok);
    assert!(
        r.failures.iter().any(|f| f.contains("content address") || f.contains("signature")),
        "{:?}",
        r.failures
    );
}

#[test]
fn altered_payload_fails() {
    let mut v: Value = serde_json::from_str(&sample()).unwrap();
    let payload = v["claims"][0]["enc_payload"].as_str().unwrap().to_string();
    let mut chars: Vec<char> = payload.chars().collect();
    let i = chars.len() - 1;
    chars[i] = if chars[i] == 'a' { 'b' } else { 'a' };
    v["claims"][0]["enc_payload"] = Value::String(chars.into_iter().collect());
    let r = report(&v.to_string());
    assert!(!r.ok, "{:?}", r.failures);
}

#[test]
fn bad_signature_fails() {
    let mut v: Value = serde_json::from_str(&sample()).unwrap();
    let sig = v["claims"][1]["sig"].as_str().unwrap().to_string();
    let mut chars: Vec<char> = sig.chars().collect();
    chars[0] = if chars[0] == '0' { '1' } else { '0' };
    v["claims"][1]["sig"] = Value::String(chars.into_iter().collect());
    let r = report(&v.to_string());
    assert!(!r.ok);
    assert!(r.failures.iter().any(|f| f.contains("signature")), "{:?}", r.failures);
}

#[test]
fn broken_parent_hash_fails() {
    let mut v: Value = serde_json::from_str(&sample()).unwrap();
    v["claims"][1]["predecessor_hashes"][0] =
        Value::String("11".repeat(32));
    let r = report(&v.to_string());
    assert!(!r.ok);
    assert!(
        r.failures.iter().any(|f| f.contains("predecessor") || f.contains("content address")),
        "{:?}",
        r.failures
    );
}

#[test]
fn missing_cosign_fails() {
    let mut v: Value = serde_json::from_str(&sample()).unwrap();
    let claims = v["claims"].as_array().unwrap().clone();
    let kept: Vec<Value> = claims
        .into_iter()
        .filter(|c| c["approves"].is_null())
        .collect();
    v["claims"] = Value::Array(kept);
    let r = report(&v.to_string());
    assert!(!r.ok);
    assert!(r.failures.iter().any(|f| f.contains("co-sign")), "{:?}", r.failures);
}

#[test]
fn missing_sponsor_fails() {
    let mut v: Value = serde_json::from_str(&sample()).unwrap();
    // An agent line whose sponsor has no actor line is a missing sponsor. The trust root
    // refuses it before any claim is checked.
    let manifest = v["manifest"]
        .as_str()
        .unwrap()
        .replace("agent agent sponsor human\n", "agent agent sponsor nobody\n");
    v["manifest"] = Value::String(manifest);
    let r = report(&v.to_string());
    assert!(!r.ok);
    assert!(
        r.failures.iter().any(|f| f.contains("nobody") || f.contains("sponsor") || f.contains("actor")),
        "{:?}",
        r.failures
    );
}

#[test]
fn sponsor_cannot_cosign() {
    let text = sponsor_approval_bundle();
    let r = report(&text);
    assert!(!r.ok, "a sponsor co-sign must fail: {:?}", r.failures);
    assert!(
        r.failures.iter().any(|f| f.contains("sponsor chain")),
        "{:?}",
        r.failures
    );
}

fn sponsor_approval_bundle() -> String {
    use std::collections::BTreeMap;

    use corant_verify::claim::{seal_fields, sign_claim, Claim, ClaimState, CONFIDENCE_ONE};
    use corant_verify::hash::{hash_bytes, hex};
    use corant_verify::manifest::Manifest;

    fn party(aid: &str, seed: [u8; 32]) -> (String, [u8; 32], [u8; 32]) {
        let pk = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        (aid.to_string(), seed, pk)
    }
    #[allow(clippy::too_many_arguments)]
    fn signed(
        aid: &str,
        seed: &[u8; 32],
        entity: &str,
        attr: &str,
        rel: &str,
        seq: u64,
        fields: BTreeMap<String, String>,
        opening: &str,
        state: ClaimState,
        approves: Option<[u8; 32]>,
    ) -> Claim {
        sign_claim(
            Claim {
                entity: entity.into(),
                attr: attr.into(),
                rel: rel.into(),
                seq,
                author: aid.into(),
                author_pubkey: [0; 32],
                enc_payload: seal_fields(&fields),
                label: vec![],
                predecessor_hashes: vec![],
                lineage_commit: hash_bytes("lineage", opening.as_bytes()),
                confidence: CONFIDENCE_ONE,
                retracts: None,
                state,
                approves,
                sig: [0; 64],
            },
            seed,
        )
    }
    fn claim_json(c: &Claim, opening: &str) -> Value {
        serde_json::json!({
            "entity": c.entity,
            "attr": c.attr,
            "rel": c.rel,
            "seq": c.seq,
            "author": c.author,
            "author_pubkey": hex(&c.author_pubkey),
            "enc_payload": hex(&c.enc_payload),
            "label": c.label,
            "predecessor_hashes": [],
            "lineage_commit": hex(&c.lineage_commit),
            "lineage_opening": opening,
            "confidence": c.confidence,
            "retracts": null,
            "state": match c.state { ClaimState::Direct => "direct", ClaimState::Proposed => "proposed" },
            "approves": c.approves.as_ref().map(|h| hex(h)),
            "sig": hex(&c.sig),
            "content_id": hex(&c.content_id()),
        })
    }

    let root = party("root", [1u8; 32]);
    let human = party("human", [2u8; 32]);
    let agent = party("agent", [3u8; 32]);
    let manifest = format!(
        "notes-identity v1\nactor root {}\nactor human {}\nactor agent {}\nvoucher root human attested\nvoucher root agent bonded\nagent agent sponsor human\n",
        hex(&root.2),
        hex(&human.2),
        hex(&agent.2),
    );
    let parsed = Manifest::parse(&manifest).unwrap();
    let mut decision_fields = BTreeMap::new();
    decision_fields.insert("text".into(), "needs an outside co-sign".into());
    let proposal = signed(
        "agent",
        &agent.1,
        "D-9",
        "decided",
        "Decision",
        1,
        decision_fields,
        "agent:log_decision",
        ClaimState::Proposed,
        None,
    );
    let approval = signed(
        "human",
        &human.1,
        "D-9",
        "decided",
        "Decision",
        2,
        BTreeMap::new(),
        "human:approve",
        ClaimState::Direct,
        Some(proposal.content_id()),
    );
    serde_json::json!({
        "format": "corant-proof-bundle v1",
        "manifest": manifest,
        "manifest_digest": parsed.digest_hex(),
        "claims": [
            claim_json(&proposal, "agent:log_decision"),
            claim_json(&approval, "human:approve"),
        ],
        "clearances": { "human": [], "agent": [] },
    })
    .to_string()
}
