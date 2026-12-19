//! Known-answer checks against the production claim encoder. The vectors were produced by
//! the notes-core main encoder for seed `[7; 32]` and the decision payload below.

use std::collections::BTreeMap;

use corant_verify::claim::{seal_fields, sign_claim, Claim, ClaimState, CONFIDENCE_ONE};
use corant_verify::hash::{hash_bytes, hex};

#[test]
fn fixed_seed_decision_matches_production_bytes() {
    let seed = [7u8; 32];
    let mut fields = BTreeMap::new();
    fields.insert("text".into(), "ship the reviewed change".into());
    let payload = seal_fields(&fields);
    assert_eq!(
        hex(&payload),
        "656e633a04000000010000000474657874000000187368697020746865207265766965776564206368616e6765"
    );
    let lineage = hash_bytes("lineage", b"agent:log_decision");
    assert_eq!(
        hex(&lineage),
        "d87f358890c8b860951c8b505ab2c5cda9126a94146f29a7b533d1f1406f1d0a"
    );
    let draft = Claim {
        entity: "D-1".into(),
        attr: "decided".into(),
        rel: "Decision".into(),
        seq: 1,
        author: "agent".into(),
        author_pubkey: [0; 32],
        enc_payload: payload,
        label: vec![],
        predecessor_hashes: vec![],
        lineage_commit: lineage,
        confidence: CONFIDENCE_ONE,
        retracts: None,
        state: ClaimState::Proposed,
        approves: None,
        sig: [0; 64],
    };
    let claim = sign_claim(draft, &seed);
    assert_eq!(
        hex(&claim.author_pubkey),
        "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c"
    );
    assert_eq!(
        hex(&claim.content_id()),
        "099c93ad3636a4531bc2e084902d0a987a4c022a15b50931373482a2b2a901f2"
    );
    assert_eq!(
        hex(&claim.sig),
        "8aad1ead72de78e1775bb8e2481ea1355a61905ffa17d494349f106693aaac5f6dcc53d17dd198e1fce3f3a8fa8f77c8e8f9a4599a3f3faf644d333da93be204"
    );
}
