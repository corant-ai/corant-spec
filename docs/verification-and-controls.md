# Verification and controls

This note is for an external reviewer. It describes how Corant decides that a control is real, and what an offline checker can confirm from a proof bundle. It does not describe customer deployments, host names, or key material.

## How a control is claimed

A control is claimed only when a named test proves it and that test can fail. Turning the check off, or removing the rule, must make the test fail. A control with no such test is marked not yet. Prose is not evidence.

The reviewer's own check is mechanical: run the offline test suite, read the controls map, and re-verify any proof bundle with `corant-verify`. The closed core stays closed. The verification surface is the specification, the schema, the sample bundle, and this checker.

## Deterministic simulation

The core is tested by deterministic simulation. A seed fixes the schedule, the faults, and the keys used by the harness. The same seed produces the same state on a repeat run. The continuous integration gate runs the workspace suite twice and requires both runs to pass.

Simulation injects the faults the control is about: a delayed or reordered message, a crashed replica, a revoked key, a co-sign that arrives before its proposal. A test that cannot be made to fail by disabling the rule does not support the claim.

Where a control has also been exercised on three hosts, that result is recorded separately and does not replace the simulation. A result proven only on one machine is described as one machine.

## Controls a reviewer should ask about

| Control | What it means | Status a reviewer should expect |
|---|---|---|
| Maker and checker | A consequential write by an agent stays pending until a qualified second person co-signs it. The sponsor cannot be that co-signer. | Claimed, including a three-host run: direct write refused, proposal pending, sponsor co-sign refused, outside co-sign accepted, second co-sign refused. |
| Responsible human | An agent-authored record resolves to the human who sponsored the agent at the time of the write. | Claimed, including the three-host run. |
| Autonomy | An agent's level limits what it may write directly. A low-level finding is a proposal. Promotion needs an evidence record. Demotion and key revocation take effect without a restart. | Levels and budgets claimed. A three-host run covered the low-level proposal path, promotion, demotion, and live revocation. |
| Change control | Definition changes are recorded, not edited in place. | Partial. History is kept. Co-signing of definition changes is not the same claim as maker and checker on tenant writes. |
| Transport authentication | A peer or client proves its key. A revoked or unknown key does not join. Parties on different trust-root epochs do not form a session. | Claimed on the authenticated path, including a three-host run. |
| Key custody | A principal's signing key stays on that principal's machine. Nodes boot from public keys. | Claimed on one machine. Rotation and shred have stated limits: wraps do not replicate, and shred is a deny list rather than destruction of every copy. |
| Durability | A killed replica recovers, and a restore cannot bring back a shredded record. | Claimed on one machine. |
| Format versioning | A newer on-disk format is refused at startup rather than misread. | Claimed on one machine. |
| Idempotent writes | A retried write does not apply twice. | Claimed on one machine. |
| Evidence and adjudication | A later projection of evidence. | Not yet. |
| Clearance-scoped projection | A query returns only what the reader's clearance admits, with a digest that every replica can cite. | Not yet. Until that lands, clearance is the compartment rule on each claim. There is no projection digest to check. |
| Organization interpretation | A later control. | Not yet. |

## What the offline checker confirms

`corant-verify` needs no server and no private core library. Given a proof bundle it checks:

- the trust root parses, and its digest matches when the bundle states one;
- each claim's content address and signature;
- each live `admit_agent` or `admit_human` claim folds into the trust root only after its signature, content address, and human author check out;
- the signing key is the one the trust root names, and is not revoked;
- every cited parent is present, the parent graph has no cycle, and a claim does not cite a more restricted parent;
- each proposal has one co-sign from an actor whose sponsor chain does not overlap the proposer's;
- a named reader's clearance covers the claims in the bundle.

A tampered payload, a bad signature, a forged admission, a broken parent address, or a missing co-sign exits non-zero.

The sample in `examples/sample-bundle/` shows these roles: a human status lineage, an agent decision proposal, an outside co-sign, and two agent findings each co-signed by that outside reviewer. It is signed with throwaway example keys generated for this repository, not production keys. The companion file `bundle.tampered.json` changes one payload byte and must fail.

## Limits

The checker does not re-run admission policy that depends on the governance bundle: required tier, grant, autonomy level, and proposal expiry. Those inputs are not signed claim fields. The checker also does not recompute the tier comparison used when one actor withdraws another actor's record.

A clearance-scoped projection digest is not part of the current records. Do not treat a passing bundle check as that later control.
