# Cross-Document Consistency Review

## What is aligned

- v2.2 count arithmetic is correct: 15 active original findings plus 8 v2.1 findings = 23; V2-VAULT-01 remains a withdrawn false positive.
- v2.2 lock order and key fencing are internally aligned between files 03 and 09.
- Caller-asserted IP is prohibited in the v2.2 limiter spec and the newer API pipeline text.
- Proposed tests are consistently marked unexecuted and findings are not closed by documentation claims.
- Owner register accurately marks material decisions open and says ADR status is unchanged.

## Material collisions and stale authority

1. **Historical architecture remains active-looking.** 10_CREDENTIAL_LIFECYCLE.md, 12_DATABASE_ARCHITECTURE.md, UDAS_ARCHITECTURE_SPECIFICATION_V2.md and ADR-017 contain old SQL/order language, while 11_VERIFICATION_PIPELINE.md marks portions historical/superseded. The new v2.2 report lists reconciliation work but does not apply supersession markers to every conflict. A reader following older canonical links can still choose different contracts.
2. **Lock order conflict with v2.1/ADR-017.** v2.1 §04 and ADR-017 describe credential then key-version locking; v2.2 proposes key registry then credential. v2.2 says its rule is canonical, but ADR-017 still points to v2.1. Until ADR and references are formally reconciled, deadlock reasoning and implementation order conflict.
3. **Audit event durability wording.** 07_AUDIT_OUTBOX_CAPACITY_AND_RECOVERY.md classifies credential use/issuance and state changes as Class A; recovery protocol's synchronous ledger-required event list names revocation, suspension, key-state and credential-rotation, not all Class A types. Clarify which Class A events require ledger ack vs only PG outbox. Current “security events” and “required events” may be interpreted inconsistently.
4. **Acceptance ID semantics.** AT-22 in the original 24_ACCEPTANCE_CRITERIA.md is startup configuration hardening; v2.2 consolidated plan says “AT-22 / AUTH-01–16” for admin and route matrix while not restating startup checks there. Both subjects need stable distinct identifiers to avoid silently dropping startup assertions.
5. **Zero-overlap and endpoint semantics.** ADR-019/021 state zero overlap and immediate revocation, while v2.2 defines an auth decision/commit point and allows requests linearized before activation to finish afterward. This can be coherent, but old language “old credential fails once activation commits” does not define whether already admitted requests count as accepted.
6. **API error mapping.** Pre-auth document leaves 429/503 “per frozen API contract”; source API/verification pipeline gives specific response behavior in places. No canonical consolidated response contract exists for limiter store failure, auth dependency outage, indeterminate ledger acknowledgement or admin route concealment.
7. **Owner decisions presented beside normative proposal.** v2.2 calls the API matrix a normative proposal and says budgets fail startup absent owner values. This correctly labels proposals, but some test/register language says a correction is specified while its needed contract is explicitly unfrozen. Avoid describing these as completed corrections without qualification.
8. **Traceability is thematic, not requirement-complete.** Mapping finding to document to broad AT does not map every explicit sub-requirement to an objective assertion and evidence owner. AT-19 and admin tests are especially broad.

## Terminology and precedence

Terms like ledger, independent ledger authority, checkpoint, anchor, event intent, commit association, accepted event and high-watermark need one normative glossary/state model. “Immediate retirement” now means final transaction commit order; “zero overlap” means authorization decision order. Use those definitions consistently in architecture and ADRs. The repository has no single approved precedence policy for v2.0, v2.1 and v2.2 proposals; v2.2's proposed-source list is helpful but not formally reflected in the ADRs.

## Required reconciliation

Before implementation planning, issue an approved consolidated architecture/ADR revision that explicitly supersedes old SQL, limiter order, IP language, provider interface, recovery assumptions, internal route permissions and AT mappings. Reconcile, rather than merely link around, the lock order and AT-22 collision. Preserve historical audit documents as history, but make canonical authority unambiguous. No existing source documents were modified in this audit.
