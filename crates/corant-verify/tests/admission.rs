//! ADR-28 F11: a live admission chain verifies, and a forged ADA does not.

use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

use corant_verify::claim::{seal_fields, sign_claim, Claim, ClaimState, CONFIDENCE_ONE};
use corant_verify::hash::{hash_bytes, hex};
use corant_verify::verify::verify_bundle_text;
use serde_json::{json, Value};

struct Party {
    aid: &'static str,
    seed: [u8; 32],
}

fn party(aid: &'static str, tag: u8) -> Party {
    Party { aid, seed: [tag; 32] }
}

fn pubkey(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

fn claim(party: &Party, entity: &str, attr: &str, rel: &str, seq: u64, fields: BTreeMap<String, String>) -> Claim {
    let draft = Claim {
        entity: entity.into(),
        attr: attr.into(),
        rel: rel.into(),
        seq,
        author: party.aid.into(),
        author_pubkey: [0; 32],
        enc_payload: seal_fields(&fields),
        label: vec![],
        predecessor_hashes: vec![],
        lineage_commit: hash_bytes("lineage", b"opening"),
        confidence: CONFIDENCE_ONE,
        retracts: None,
        state: ClaimState::Direct,
        approves: None,
        sig: [0; 64],
    };
    sign_claim(draft, &party.seed)
}

fn claim_json(c: &Claim) -> Value {
    json!({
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
        "lineage_opening": "opening",
        "confidence": c.confidence,
        "retracts": null,
        "state": "direct",
        "approves": null,
        "sig": hex(&c.sig),
        "content_id": hex(&c.content_id()),
    })
}

fn manifest(root: &Party, alice: &Party, node: &Party) -> String {
    format!(
        "notes-identity v1\nactor {} {}\nactor {} {}\nactor {} {}\nvoucher root alice attested\nnode 1 {}\n",
        root.aid,
        hex(&pubkey(&root.seed)),
        alice.aid,
        hex(&pubkey(&alice.seed)),
        node.aid,
        hex(&pubkey(&node.seed)),
        node.aid
    )
}

fn bundle(manifest: &str, claims: &[Claim]) -> String {
    json!({
        "format": "corant-proof-bundle v1",
        "manifest": manifest,
        "claims": claims.iter().map(claim_json).collect::<Vec<_>>(),
    })
    .to_string()
}

fn fields(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

fn admitted_bundle() -> (String, Party, Party, Claim) {
    let root = party("root", 1);
    let alice = party("alice", 2);
    let node = party("node-1", 3);
    let bot = party("bot2", 4);
    let ada = claim(
        &alice,
        "bot2",
        "admit_agent",
        "Autonomy",
        0,
        fields(&[
            ("grants", "log_decision:L1"),
            ("pubkey", &hex(&pubkey(&bot.seed))),
            ("tier", "attested"),
        ]),
    );
    let wrote = claim(
        &bot,
        "D-bot",
        "log",
        "Decision",
        0,
        fields(&[("text", "live")]),
    );
    let text = bundle(&manifest(&root, &alice, &node), &[ada.clone(), wrote]);
    (text, alice, bot, ada)
}

#[test]
fn a_live_admission_chain_verifies() {
    let (text, _, _, _) = admitted_bundle();
    let report = verify_bundle_text(&text);
    assert!(report.ok, "{:?}", report.failures);
}

#[test]
fn a_forged_admission_fails_with_exit_1() {
    let (text, _, bot, ada) = admitted_bundle();
    let mut value: Value = serde_json::from_str(&text).unwrap();
    // Keep the admitted key's business claim, and replace the ADA signature with
    // bytes the named author did not produce.
    let mut sig = ada.sig;
    sig[0] ^= 0xff;
    value["claims"][0]["sig"] = json!(hex(&sig));
    let forged = value.to_string();
    let report = verify_bundle_text(&forged);
    assert!(!report.ok, "forged ADA verified: {:?}", report.failures);
    assert!(
        report.failures.iter().any(|f| f.contains("signature")),
        "{:?}",
        report.failures
    );

    let dir = std::env::temp_dir().join(format!("corant-f11-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("forged.json");
    fs::write(&path, &forged).unwrap();
    let ran = Command::new(env!("CARGO_BIN_EXE_corant-verify"))
        .args(["bundle", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(ran.status.code(), Some(1), "{}", String::from_utf8_lossy(&ran.stdout));
    let _ = bot;
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_human_admission_anchors_the_agent_that_human_admits() {
    let root = party("root", 1);
    let alice = party("alice", 2);
    let node = party("node-1", 3);
    let carol = party("carol", 6);
    let bot = party("bot2", 4);
    let adm = claim(
        &root,
        "carol",
        "admit_human",
        "Autonomy",
        0,
        fields(&[
            ("grants", "manage_autonomy"),
            ("pubkey", &hex(&pubkey(&carol.seed))),
            ("tier", "attested"),
        ]),
    );
    let ada = claim(
        &carol,
        "bot2",
        "admit_agent",
        "Autonomy",
        0,
        fields(&[
            ("grants", "log_decision:L1"),
            ("pubkey", &hex(&pubkey(&bot.seed))),
            ("tier", "bonded"),
        ]),
    );
    let wrote = claim(&bot, "D-bot", "log", "Decision", 0, fields(&[("text", "chain")]));
    // Reverse order: the fold waits until each admission author is in the trust root.
    let text = bundle(&manifest(&root, &alice, &node), &[wrote, ada, adm.clone()]);
    let report = verify_bundle_text(&text);
    assert!(report.ok, "{:?}", report.failures);

    let mut value: Value = serde_json::from_str(&text).unwrap();
    value["claims"].as_array_mut().unwrap().pop();
    let missing = value.to_string();
    let report = verify_bundle_text(&missing);
    assert!(!report.ok, "chain without the human admission verified");
    let _ = adm;
}

#[test]
fn an_unknown_key_without_its_admission_fails() {
    let root = party("root", 1);
    let alice = party("alice", 2);
    let node = party("node-1", 3);
    let bot = party("bot2", 4);
    let wrote = claim(&bot, "D-bot", "log", "Decision", 0, fields(&[("text", "no")]));
    let report = verify_bundle_text(&bundle(&manifest(&root, &alice, &node), &[wrote]));
    assert!(!report.ok);
    assert!(
        report.failures.iter().any(|f| f.contains("not in the trust root")),
        "{:?}",
        report.failures
    );
}

#[test]
fn an_agent_cannot_author_an_admission() {
    let root = party("root", 1);
    let alice = party("alice", 2);
    let node = party("node-1", 3);
    let agent = party("agent", 5);
    let bot = party("bot2", 4);
    let manifest = format!(
        "{}agent agent sponsor alice\n",
        manifest(&root, &alice, &node).replace(
            "voucher root alice attested\n",
            &format!(
                "actor agent {}\nvoucher root alice attested\nvoucher alice agent bonded\n",
                hex(&pubkey(&agent.seed))
            ),
        )
    );
    let ada = claim(
        &agent,
        "bot2",
        "admit_agent",
        "Autonomy",
        0,
        fields(&[
            ("grants", ""),
            ("pubkey", &hex(&pubkey(&bot.seed))),
            ("tier", "bonded"),
        ]),
    );
    let report = verify_bundle_text(&bundle(&manifest, &[ada]));
    assert!(!report.ok, "{:?}", report.failures);
    assert!(
        report.failures.iter().any(|f| f.contains("is an agent")),
        "{:?}",
        report.failures
    );
}
