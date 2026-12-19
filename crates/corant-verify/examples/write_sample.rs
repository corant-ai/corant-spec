//! Write the M17-shaped sample bundle with fresh example keys. Private keys are not saved.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;

use corant_verify::claim::{seal_fields, sign_claim, Claim, ClaimState, CONFIDENCE_ONE};
use corant_verify::hash::{hash_bytes, hex};
use corant_verify::manifest::Manifest;
use serde_json::{json, Value};

fn seed() -> [u8; 32] {
    let mut b = [0u8; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut b)
        .unwrap();
    b
}

fn pubkey(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

struct Party {
    aid: &'static str,
    seed: [u8; 32],
}

#[allow(clippy::too_many_arguments)]
fn claim(
    party: &Party,
    entity: &str,
    attr: &str,
    rel: &str,
    seq: u64,
    fields: BTreeMap<String, String>,
    preds: Vec<[u8; 32]>,
    opening: &str,
    state: ClaimState,
    approves: Option<[u8; 32]>,
) -> (Claim, String) {
    let draft = Claim {
        entity: entity.into(),
        attr: attr.into(),
        rel: rel.into(),
        seq,
        author: party.aid.into(),
        author_pubkey: [0; 32],
        enc_payload: seal_fields(&fields),
        label: vec![],
        predecessor_hashes: preds,
        lineage_commit: hash_bytes("lineage", opening.as_bytes()),
        confidence: CONFIDENCE_ONE,
        retracts: None,
        state,
        approves,
        sig: [0; 64],
    };
    (sign_claim(draft, &party.seed), opening.to_string())
}

fn fields(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn claim_json(c: &Claim, opening: &str) -> Value {
    json!({
        "entity": c.entity,
        "attr": c.attr,
        "rel": c.rel,
        "seq": c.seq,
        "author": c.author,
        "author_pubkey": hex(&c.author_pubkey),
        "enc_payload": hex(&c.enc_payload),
        "label": c.label,
        "predecessor_hashes": c.predecessor_hashes.iter().map(|h| hex(h)).collect::<Vec<_>>(),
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

fn main() {
    let root = Party { aid: "root", seed: seed() };
    let human = Party { aid: "human", seed: seed() };
    let bob = Party { aid: "bob", seed: seed() };
    let agent = Party { aid: "agent", seed: seed() };
    let n1 = Party { aid: "node-1", seed: seed() };
    let n2 = Party { aid: "node-2", seed: seed() };
    let n3 = Party { aid: "node-3", seed: seed() };

    let manifest = format!(
        "notes-identity v1\n\
         # example trust root; keys generated for this sample only\n\
         actor root {}\n\
         actor human {}\n\
         actor bob {}\n\
         actor agent {}\n\
         actor node-1 {}\n\
         actor node-2 {}\n\
         actor node-3 {}\n\
         voucher root human attested\n\
         voucher root bob attested\n\
         voucher root agent bonded\n\
         agent agent sponsor human\n\
         node 1 node-1\n\
         node 2 node-2\n\
         node 3 node-3\n",
        hex(&pubkey(&root.seed)),
        hex(&pubkey(&human.seed)),
        hex(&pubkey(&bob.seed)),
        hex(&pubkey(&agent.seed)),
        hex(&pubkey(&n1.seed)),
        hex(&pubkey(&n2.seed)),
        hex(&pubkey(&n3.seed)),
    );
    let parsed = Manifest::parse(&manifest).expect("sample manifest");

    let (status1, o1) = claim(
        &human,
        "ops",
        "state",
        "Status",
        1,
        fields(&[("note", "opened"), ("state", "open")]),
        vec![],
        "human:set_status",
        ClaimState::Direct,
        None,
    );
    let (status2, o2) = claim(
        &human,
        "ops",
        "state",
        "Status",
        2,
        fields(&[("note", "reviewed"), ("state", "open")]),
        vec![status1.content_id()],
        "human:set_status",
        ClaimState::Direct,
        None,
    );
    let (decision, o3) = claim(
        &agent,
        "D-1",
        "decided",
        "Decision",
        1,
        fields(&[("text", "ship the reviewed change")]),
        vec![status2.content_id()],
        "agent:log_decision",
        ClaimState::Proposed,
        None,
    );
    let (approval, o4) = claim(
        &bob,
        "D-1",
        "decided",
        "Decision",
        2,
        BTreeMap::new(),
        vec![],
        "bob:approve",
        ClaimState::Direct,
        Some(decision.content_id()),
    );
    let (finding1, o5) = claim(
        &agent,
        "F-1",
        "filed",
        "Finding",
        1,
        fields(&[("claim", "first finding"), ("lens", "human"), ("sev", "SEV-4")]),
        vec![],
        "agent:file_finding",
        ClaimState::Proposed,
        None,
    );
    let (approve1, o6) = claim(
        &bob,
        "F-1",
        "filed",
        "Finding",
        2,
        BTreeMap::new(),
        vec![],
        "bob:approve",
        ClaimState::Direct,
        Some(finding1.content_id()),
    );
    let (finding2, o7) = claim(
        &agent,
        "F-2",
        "filed",
        "Finding",
        1,
        fields(&[("claim", "second finding"), ("lens", "human"), ("sev", "SEV-4")]),
        vec![],
        "agent:file_finding",
        ClaimState::Proposed,
        None,
    );
    let (approve2, o8) = claim(
        &bob,
        "F-2",
        "filed",
        "Finding",
        2,
        BTreeMap::new(),
        vec![],
        "bob:approve",
        ClaimState::Direct,
        Some(finding2.content_id()),
    );

    let bundle = json!({
        "format": "corant-proof-bundle v1",
        "source": {
            "revision": "a0d2b3c7113b06d07b64cc7286ef7fecdd9cabfc",
            "scenario": "M17 three-host roles: agent proposal, outside approval, two findings, status lineage"
        },
        "manifest": manifest,
        "manifest_digest": parsed.digest_hex(),
        "claims": [
            claim_json(&status1, &o1),
            claim_json(&status2, &o2),
            claim_json(&decision, &o3),
            claim_json(&approval, &o4),
            claim_json(&finding1, &o5),
            claim_json(&approve1, &o6),
            claim_json(&finding2, &o7),
            claim_json(&approve2, &o8),
        ],
        "clearances": {
            "human": [],
            "bob": [],
            "agent": []
        },
        "reader": { "aid": "bob", "clearance": [] }
    });

    let dir = "examples/m17-3host-sample";
    fs::create_dir_all(dir).unwrap();
    let text = serde_json::to_string_pretty(&bundle).unwrap() + "\n";
    fs::write(format!("{dir}/bundle.json"), &text).unwrap();

    let mut tampered: Value = serde_json::from_str(&text).unwrap();
    let payload = tampered["claims"][2]["enc_payload"].as_str().unwrap().to_string();
    let mut chars: Vec<char> = payload.chars().collect();
    chars[10] = if chars[10] == '0' { '1' } else { '0' };
    tampered["claims"][2]["enc_payload"] = Value::String(chars.into_iter().collect());
    fs::write(
        format!("{dir}/bundle.tampered.json"),
        serde_json::to_string_pretty(&tampered).unwrap() + "\n",
    )
    .unwrap();
}
