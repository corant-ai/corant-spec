# Corant claim and proof, version 1

This note describes the records an auditor can check without running a Corant server. The byte rules are the ones in the closed core at revision `a0d2b3c7113b06d07b64cc7286ef7fecdd9cabfc`. The open checker is `corant-verify`.

A claim is a signed business record: who wrote it, what it says, which earlier records it depends on, and which confidentiality compartments it carries. A proof bundle is a file that holds those records, the trust root that names the signing keys, and the clearances the checker needs. The checker recomputes every address and signature from the bytes. A changed payload, a bad signature, a missing parent, or a missing co-sign fails the check.

## What a reader can rely on

- Each claim has one content address. Changing any signed field changes that address, and the signature no longer matches.
- The signature is checked with the author's public key. The private key is never part of the bundle.
- The trust root lists each actor and the public key bound to that actor. A claim signed by a key the trust root does not name is refused.
- A bundle may also carry signed live-admission claims (`rel` `Autonomy`, `attr` `admit_agent` or `admit_human`). The checker verifies each admission's content address and signature, requires the author to be a known human who is not a node and not revoked, and only then adds the admitted actor. A forged admission fails the check. Business claims are checked against the trust root after those admissions fold.
- A claim may name earlier claims. In a proof bundle every named parent must be present, and a claim may not cite a parent whose compartments it does not itself carry.
- Some writes take effect only after a second person co-signs them. The co-sign is itself a signed claim. The co-signer must not share a sponsor chain with the proposer.
- Confidentiality is a set of compartment names on the claim. A reader may see the claim only when the reader's clearance contains every one of those names. An empty set is public.

There is no separate clearance digest in this revision. A clearance-scoped projection digest is a later control and is not part of the records specified here. The checker applies the compartment rule directly.

## Terms

| Term | Meaning |
|---|---|
| Claim | One signed record. |
| Content address | The 32-byte name of a claim, computed from its signed fields. |
| Trust root | The `notes-identity v1` file that binds actor names to public keys. |
| Lineage commitment | A 32-byte value that binds the claim to the writer's lineage opening. |
| Proposal | A claim that does not take effect until it is co-signed. |
| Co-sign | A claim whose only job is to approve one proposal. |
| Compartment | One confidentiality name. A claim's label is a sorted set of compartments. |
| Clearance | The compartments a named reader is allowed to read. |

## Proof bundle

The bundle is JSON. The schema is `spec/proof-bundle.schema.json`. The format token is exactly `corant-proof-bundle v1`.

The bundle carries:

- `manifest`: the trust-root text.
- `manifest_digest`: optional. When present, it must equal the digest defined below.
- `claims`: the signed records, each with the signed fields plus `sig` and `content_id`.
- `clearances`: optional map from actor name to that actor's clearance. Required for every author of a co-sign or a retraction, because those checks read the author's clearance.
- `reader`: optional. When present, every claim in the bundle must be readable under that reader's clearance.
- `lineage_opening` on a claim: optional. When present, the lineage commitment must equal the hash of that opening.
- `source`: optional note for humans. The checker ignores it.

Hex fields are lowercase or uppercase hex. A 32-byte value is 64 hex characters. A signature is 128 hex characters.

`corant-verify bundle <path>` prints a pass or fail report and exits 0 only when every check passes. `corant-verify --json bundle <path>` prints the same report as JSON.

## Trust root

The first non-empty, non-comment line is exactly `notes-identity v1`. Later lines are one of:

```text
actor <aid> <64-hex-public-key>
voucher <from> <to> <anonymous|bonded|attested|root>
epoch <positive-integer>
revoke <aid> <64-hex-public-key> <epoch>
node <positive-integer> <aid>
agent <aid> sponsor <human>
agent <aid> sponsor <human> from <epoch>
```

Blank lines and lines starting with `#` are ignored. An actor name is 1 to 64 characters from `A-Z`, `a-z`, `0-9`, `_`, and `-`. The first `actor` line is the deployment root. Actor names and public keys are each unique.

A voucher names two declared actors and one of the four tiers. The root cannot be revoked. A `revoke` epoch is from 2 through the manifest epoch, and it means that key is not valid at that epoch or later. The default epoch, when no `epoch` line is present, is 1.

A `node` line binds a positive node id to a declared actor. A node actor is not the root and does not appear in a voucher.

An `agent` line names the human who sponsors that agent. The sponsor is not an agent, not a node, and not the agent itself. Every agent has a sponsor from epoch 1. An agent may not author a voucher. At a given epoch, the sponsor in force is the line with the greatest `from` that is still less than or equal to that epoch. The sponsor chain of an actor is the actor, plus that sponsor when the actor is an agent.

### Trust-root digest

The digest is SHA-256 over a canonical encoding of the parsed content, not over the raw text. Comments and spacing do not change it. The domain string is `identity-manifest`.

The encoding is defined in the next section. The digest absorbs, in order:

1. The actor count, then each actor name and its 32 public-key bytes, in declaration order.
2. The voucher count, then each voucher's from, to, and tier, in declaration order.
3. Only if any node is declared: the string `nodes`, the node count, then each node id and actor, sorted by node id.
4. Only if the epoch is not 1 or any revoke is present: the string `epoch`, the epoch, the revoke count, then each revoke's actor, public key, and epoch, in declaration order.
5. Only if any sponsor is present: the string `sponsors`, the sponsor count, then each agent, from-epoch, and sponsor, sorted by agent then from-epoch.

## Canonical encoding

Every digest starts with one length byte, then the domain bytes. Domain strings used here are shorter than 256 bytes. Each following field has a one-byte type tag:

| Tag | Field | Bytes after the tag |
|---|---|---|
| `0x01` | byte string | 8-byte big-endian length, then the bytes |
| `0x02` | text | 8-byte big-endian length, then the UTF-8 bytes |
| `0x03` | unsigned 64-bit integer | 8 bytes, big-endian |
| `0x05` | 32-byte digest | the 32 bytes |
| `0x06` | present optional digest | the digest field |
| `0x07` | absent optional digest | nothing |
| `0x08` | sequence | 8-byte big-endian count, then the items |

A digest sequence writes each 32-byte digest with no extra tag. A text sequence writes each string as an 8-byte big-endian length plus the UTF-8 bytes.

A single-value digest, used for a lineage commitment, is the domain hash of one byte-string field.

## Claim record

Signed fields, in the order they enter the content address:

| Field | Meaning |
|---|---|
| `entity`, `attr`, `rel` | The coordinate the claim sits on. |
| `seq` | The author's sequence number. |
| `author` | The actor name. |
| `author_pubkey` | The 32-byte public key that must match the trust root. |
| `enc_payload` | The sealed payload bytes. |
| `label` | Compartment names. Hashed in sorted order, duplicates removed. |
| `predecessor_hashes` | Parent content addresses, in the order the author declared. |
| `lineage_commit` | 32-byte lineage commitment. The all-zero value is refused. |
| `confidence` | Fixed-point confidence in parts per million. `1000000` means 1.0. |
| `retracts` | Optional content address of the claim this record withdraws. |
| `state` | `direct`, or `proposed` when the claim waits for a co-sign. |
| `approves` | Optional content address of the proposal this record co-signs. |

`sig` is not part of the content address. It is an Ed25519 signature over the 32 content-address bytes.

The content address uses domain `claim-id` and absorbs the fields above as text, unsigned integers, byte strings, a text sequence, a digest sequence, a digest, and an optional digest. `state` and `approves` are absorbed only when they differ from the default: a proposed claim also absorbs the text `state` and the text `proposed`; a co-sign also absorbs the text `approves` and the proposal address. An older direct claim therefore keeps the address it had before those two fields existed.

### Public payload

A non-confidential payload begins with the four bytes `enc:`. The field map that follows is tag `0x04`, a 4-byte big-endian pair count, then each key and value as a 4-byte big-endian length plus UTF-8 bytes. Keys are stored in sorted order and must be unique. The checker accepts other payload bytes for address and signature checks, and it requires a co-sign's payload to be the empty field map.

The records in the sample use these coordinates:

| Relation | Attribute | Entity | Fields |
|---|---|---|---|
| `Status` | `state` | the track | `note`, `state` |
| `Finding` | `filed` | the finding id | `claim`, `lens`, `sev` |
| `Decision` | `decided` | the decision id | `text` |

A status value is one of `open`, `in-progress`, `blocked`, `done`, `superseded`. A finding severity is one of `SEV-1` through `SEV-4`. A finding lens is one of `claude`, `gemini`, `grok`, `human`, `tier0`.

### Lineage commitment

The production writer sets the commitment to the lineage-domain hash of `<actor>:<template>`. Examples in the sample are `human:set_status`, `agent:log_decision`, `agent:file_finding`, and `bob:approve`. The checker requires a non-zero commitment, and it checks an opening only when the bundle supplies one.

## Checks the offline tool performs

1. The bundle parses, the format token matches, and the trust root parses.
2. Each claim's content address matches its signed fields, and each signature verifies under `author_pubkey`.
3. `author_pubkey` is the key the trust root binds to `author`, and that key is not revoked at the trust-root epoch.
4. The lineage commitment is not zero. A supplied opening must hash to that commitment.
5. Every predecessor is present. The citing claim's label contains every compartment of the parent. The parent graph has no cycle.
6. A retraction names a present target, its label covers the target, and the retractor's clearance covers the target. The closed core also requires the retractor's tier to be at least the target author's tier. That tier walk needs the full identity rules and is not repeated by this checker.
7. A co-sign is direct, is not itself a retraction, names a present proposal on the same coordinate, carries a label and a clearance that cover the proposal, and has disjoint sponsor chains from the proposer at the trust-root epoch. A proposal that has been retracted is not co-signed. One proposal has at most one co-sign. Every remaining proposal must have a co-sign.
8. When a reader is named, that reader's clearance covers every claim label.

Admission in the running system can defer a parent that has not arrived yet. A proof bundle is a finished record, so a missing parent fails.

The running system also judges template tier, grant, autonomy level, and proposal expiry from governance records and admission stamps that are not fields of the signed claim. Those judgments are outside this bundle. The sample bundle shows this path: an agent decision is proposed rather than written directly, and an outside reviewer co-signs it.

## Out of scope

- No clearance digest. Labels and clearances are checked by set inclusion.
- No production keys. The sample bundle is signed with throwaway example keys generated for this repository.
- No private governance bundle, vault key, or customer record.
