# Cross-Document Consistency Report

## Consistent improvements

- UDAS_ARCHITECTURE_SPECIFICATION_V2.md labels old expiry SQL historical and links to the v2.1 post-lock proposal.
- 11_VERIFICATION_PIPELINE.md rejects caller-supplied IP and puts pre-auth controls before application authentication.
- The Vault profile and ADR-016 preserve provider uncertainty and no-fallback language.
- The lifecycle document and ADR-017 mark statement_timestamp transaction rules as historical.
- Acceptance criteria, test strategy and v2.1 §12 split raw-byte M1 from future rejection-sampling/HKDF tests.
- Diagrams inspected include component, verification, deployment, lifecycle, tenant isolation, Vault, recovery, audit and issuance flows. They remain diagrams; detailed sequencing should defer to prose.

## Contradictions and gaps remaining

1. **Recovery anchor absent:** v2.1 §05 requires a watermark applicable to restored LSN but defines no backup-to-ledger sequence binding (NEW-001).
2. **Issuance/key rotation:** v2.1 §04 fences verification, not issuer final commit; §09 computes candidate verifier before DB write. Old key may be Verify-only/Retired before issuance commit (NEW-002).
3. **Pre-auth database wording:** v2.1 §06 says no DB call before limiter, then says PostgreSQL fallback for Redis failure (NEW-003). AT-16 counters are undefined around the contradiction.
4. **Vault identity split:** v2.1 §03 runtime ACL and other interface docs differ on which principal may create/retire/read metadata (NEW-004).
5. **Authorization matrix:** AT-11 refers to a matrix that is not present in the examined canonical documents (NEW-005).
6. **Idempotency winner response:** v2.1 §09 says concurrent loser gets 409, while older 07_BEARER_ENGINE_SPECIFICATION.md permits either 409 or 200 replay status. Mark older behavior superseded after API review.
7. **Audit poison capacity:** v2.1 §08 says poison rows are never discarded but does not define disk capacity and mutation behavior at saturation (NEW-006).
8. **Application credential zero overlap:** AT-23 specifies outcomes but not a single-active invariant/cache freshness model (NEW-007).
9. AT-01 uniform randomness is not a test oracle; test approved CSPRNG source and byte construction.
10. AT-06, AT-16, AT-18, AT-21 and AT-24 lack fixed timing, quota, provider, propagation or policy parameters.
11. AT-13 depends on a NULL truth table not included in the reviewed test definition.
12. AT-11 role-matrix precondition is not fulfilled.
13. Remediation executive summary claims 14 findings while register/traceability include all 15 (NEW-008).

## ADR and owner status

No ADR status change was made by this audit. ADR-016 (provider), ADR-017 (transaction), ADR-018 (recovery/outbox) and ADR-019 (application/admin authentication) remain Proposed. Owner selections in UDAS_OWNER_DECISION_REGISTER_V2.md are directions, not approvals.

## Links and traceability

Relative local links in the remediation directory were checked; no missing local targets were found. This does not verify every Markdown anchor. Finding traceability is readable, but proposed tests do not uniformly have objective execution evidence. Historical v1.1 records and withdrawn V2-VAULT-01 are preserved and are not current closure claims.
