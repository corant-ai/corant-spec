![Corant corant-spec: verify AI work without trusting the vendor. Open format, JSON Schema, offline verifier.](docs/assets/banner.svg)

# corant-spec

When AI agents work alongside humans on real business decisions, a screenshot or a vendor's log isn't proof. Sooner or later an auditor, regulator, customer, or security team asks: *Who actually did this? Did a human sign off? Was the record changed after the fact?*

**Corant** ([corant.ai](https://corant.ai)) is the enterprise system of record where humans and AI coworkers work side by side. When you need to prove what happened, Corant exports a **proof bundle**: a single self-contained JSON file containing the signed records, who authored each one, which human co-signed it, and how every step links together.

**This repository** is the open (Apache-2.0) way to check those files yourself, **offline on your own machine**, with no network call and no Corant server, so you never have to take Corant's word for what a record contains.

## The Corant ecosystem

![Corant and Corant Homes export a corant-proof-bundle v1 JSON file. You check it locally with corant-verify, offline: exit 0 means pass, exit 1 means fail.](docs/assets/ecosystem-flow.svg)

| Piece | What it is |
|---|---|
| [corant.ai](https://corant.ai) | The Corant platform: the enterprise system of record for teams of humans and AI coworkers. |
| [homes.corant.ai](https://homes.corant.ai) | **Corant Homes**, a live 14-day public build (Dec 19, 2026 to Jan 2, 2027) of a synthetic single-family rental operator that publishes verifiable proof bundles anyone can download and check. |
| `corant-spec` (this repo) | The open `corant-proof-bundle v1` specification, JSON Schema, sample bundles, and notes for reviewers. |
| `corant-verify` (in [`crates/corant-verify`](crates/corant-verify)) | The open-source command-line verifier that checks a proof bundle locally. |

In short: Corant and Corant Homes export a `corant-proof-bundle v1` JSON file, and you run `corant-verify` on that file yourself.

## Quickstart

### Option 1: Paste into your coding agent

Copy this prompt into Cursor, Claude Code, Codex, or any other coding agent:

```text
Clone https://github.com/corant-ai/corant-spec.git and work inside the cloned folder.

1. Build corant-verify and run it on examples/sample-bundle/bundle.json,
   which should be valid.
2. Run corant-verify on examples/sample-bundle/bundle.tampered.json,
   which is the same bundle with one byte changed.
3. Copy examples/sample-bundle/bundle.json to a temporary file, change one
   signed field in the copy, and run corant-verify on the copy.

Then explain in plain English what passed, what failed, and what
corant-verify checked. Show the exit code of each run.
```

### Option 2: Run it yourself from the terminal

Requires [Rust](https://rustup.rs) 1.94+ and Git.

```bash
git clone https://github.com/corant-ai/corant-spec.git
cd corant-spec

# 1. Check the included sample bundle. Expect exit 0.
cargo run -p corant-verify -- bundle examples/sample-bundle/bundle.json
echo $?
```

```text
PASS corant-proof-bundle v1
manifest digest: 4f70d12096b765d1cb2073605565137ba87deb1cae7870c060f15c9f93e688c0
claims: 8  signatures: 8  approvals: 3  readable: 8
```

```bash
# 2. Copy the sample, change one signed field, and check the copy. Expect exit 1.
cp examples/sample-bundle/bundle.json /tmp/corant-sample-copy.json
sed -i '0,/"seq": 2,/s//"seq": 3,/' /tmp/corant-sample-copy.json   # macOS: sed -i '' '...'
cargo run -p corant-verify -- bundle /tmp/corant-sample-copy.json
echo $?
```

```text
FAIL corant-proof-bundle v1
manifest digest: 4f70d12096b765d1cb2073605565137ba87deb1cae7870c060f15c9f93e688c0
claims: 8  signatures: 7  approvals: 3  readable: 8
 - claim 1 (human): content address does not match the signed fields
 - claim 1: signature does not verify
 - claim 2: predecessor 09d883acb231b2e4941b51401c4a57dc429a72af3feedd4ed48fbdae84f11852 is not in the bundle
```

The repo also ships that failure case ready-made: `examples/sample-bundle/bundle.tampered.json` differs from the sample by one changed payload byte and exits 1.

```bash
cargo run -p corant-verify -- bundle examples/sample-bundle/bundle.tampered.json

# Machine-readable report:
cargo run -p corant-verify -- --json bundle examples/sample-bundle/bundle.json

# The checker's own test suite (the tamper cases are in crates/corant-verify/tests/):
cargo test
```

**Exit codes:** `0` means every check passed. `1` means at least one check failed, or the file could not be read or parsed. `2` means the command line was wrong (usage: `corant-verify [--json] bundle <path>`).

The sample bundle holds 8 claims: a human status history, an AI agent's decision proposal and two findings, and an outside reviewer's co-sign on each of those three proposals. It is signed with throwaway example keys generated for this repository.

## What `corant-verify` checks

Given a bundle file, `corant-verify` checks:

- **Format and structure.** The file is valid JSON and declares the format `corant-proof-bundle v1`, and the trust root inside it parses.
- **Trust-root digest.** If the bundle states a `manifest_digest`, it must match the digest computed from the trust root.
- **Content address.** Each claim's `content_id` is recomputed from its signed fields and must match. Duplicate content addresses fail.
- **Signatures.** Each claim carries an Ed25519 signature that must verify under its `author_pubkey`.
- **Live admissions.** A signed `admit_agent` or `admit_human` claim folds into the trust root only after its content address and signature check out, and only when its author is a known human who is not a node and not revoked. A human admission must be authored by the root. An agent admission must be authored by a human whose tier is at least the tier being vouched, and its grants may name only `L0` or `L1`. Business claims are checked after those admissions fold, so an author admitted live can appear in the bundle without being named in the genesis trust root.
- **Known, unrevoked signers.** The author must be listed in the trust root, the signing key must be the key bound to that author, and that key must not be revoked at the trust root's epoch. An AI agent author must have a human sponsor.
- **Lineage commitment.** Each claim's lineage commitment must be non-zero, and a supplied lineage opening must hash to it.
- **Links between records.** Every earlier record a claim cites must be present in the bundle, the graph of those links must have no cycle, and a claim may not cite a more restricted record than its own label allows.
- **Retractions.** A retraction must name a record that is present, its label must cover that record, and the retracting author's clearance must cover it.
- **Human sign-off.** Every proposal must have exactly one valid co-sign. The co-sign must be on the same record, must be cleared to read the proposal, and the co-signer must not share a sponsor chain with the proposer (so an AI agent's sponsor cannot co-sign its own agent's proposal). A retracted proposal cannot be co-signed.
- **Reader clearance.** If the bundle names a reader, that reader's clearance must cover every claim in it.

The report lists each failed check with the claim index it applies to.

### What a passing check does not tell you

- It confirms the records in the file are intact, signed by keys the trust root names, properly linked, and co-signed where required. It does not judge whether the recorded business decision was correct.
- It trusts the trust root carried inside the bundle. To rely on a result, confirm the trust root (or its digest) with the bundle's issuer through a channel you already trust.
- A live admission is checked from the signed claim and the trust root. The checker does not re-run the governance bundle: it does not confirm that the sponsor holds each granted template, and it does not apply a later `grant_agent` or `revoke` claim. A `revoke` line already in the trust root still binds. It also does not recompute proposal expiry, or the tier comparison used when one actor retracts another actor's record.
- Clearance is checked as set inclusion on each claim's compartments. A clearance-scoped projection digest is not part of this version of the format.

## Repository map

| Path | What it is |
|---|---|
| [`spec/claim-and-proof-v1.md`](spec/claim-and-proof-v1.md) | The `corant-proof-bundle v1` specification: terms, bundle contents, trust-root format, canonical encoding, claim fields, and the list of checks. |
| [`spec/proof-bundle.schema.json`](spec/proof-bundle.schema.json) | JSON Schema (draft 2020-12) for the bundle file. |
| [`crates/corant-verify/`](crates/corant-verify) | Source of the offline checker, plus its tests. |
| [`examples/sample-bundle/`](examples/sample-bundle) | `bundle.json`, a valid sample that exits 0, and `bundle.tampered.json`, the same bundle with one payload byte changed, which exits 1. |
| [`docs/verification-and-controls.md`](docs/verification-and-controls.md) | Notes for external reviewers: how controls are claimed and tested, the controls map, and the checker's limits. |
| [`LICENSE`](LICENSE) | Apache-2.0. |

## What's in this repository, and what isn't

This repository contains everything needed to **check** a Corant proof bundle independently: the format definition, the schema, reference samples, and the checker source. That is deliberate. Verification should not depend on software you can't inspect.

It does not contain the Corant platform itself, which stores, signs, and governs records and exports proof bundles. That platform is described at [corant.ai](https://corant.ai). The sample bundles here use throwaway example keys and contain no customer data.

If your team is evaluating Corant, [request early access](https://corant.ai/early-access).

## License

Apache-2.0. See [`LICENSE`](LICENSE).
