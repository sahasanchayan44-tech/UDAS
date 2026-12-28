# Vault Conformance Review

## What is improved

The v2.1 profile correctly refuses to treat a textual `vault:vN:` result as raw tag bytes, requires a pinned release, separates logical UDAS key state from Vault physical state, excludes local fallback, and calls out HMAC generation/verification thresholds. Current HashiCorp Transit API documentation describes HMAC key type and HMAC endpoints; it says `min_encryption_version` constrains HMAC generation and `min_decryption_version` the minimum version allowed for HMAC verification. The same API documents HMAC key size and response examples. These are documentation facts, not evidence for a particular deployment: [HashiCorp Transit API](https://developer.hashicorp.com/vault/api-docs/secret/transit).

## Remaining conformance blockers

1. **No release pin:** the profile explicitly has no selected Vault version, edition, engine plugin version, or support window. Current online docs are versioned and behavior may differ.
2. **Tag representation is undecided:** two DB formats are allowed (opaque provider string or raw tag plus native version). This prevents a stable verifier schema and known-answer assertion until one is selected.
3. **Response/version attribution:** generation must prove which native version actually generated the tag. `key_version` semantics and HMAC response prefix differ across simple/batch examples in the cited docs. A registry mapping alone cannot prove a response used the requested version if request/response does not attest it; version-specific test and threshold rules are required.
4. **Verify endpoint behavior:** whether explicit historical version is inferred from provider string, how malformed vs mismatch are represented, and whether ACLs can permit verify without wider capabilities must be tested against the pinned build.
5. **Identity split:** data-plane MAC-only and control-plane lifecycle operations need distinct Vault identities/interfaces (V2.1-NEW-004). The app runtime must not inherit key creation/configuration rights for a convenience API.
6. **Token/auth lifecycle:** “short-lived where supported” is not a concrete method for self-hosted Docker. Token acquisition, audience/binding, renewal/revocation, auth-agent compromise, seal/unseal and root-token custody need a selected operating profile.
7. **Rotation side effects:** raising a native minimum verification version may retire a range, not one version. Provider threshold/config mutation and logical registry update are not atomic. A staged reconciliation state and exact failure transitions are needed.
8. **Backup:** Vault restore could roll back key versions/configuration while PostgreSQL reflects later UDAS mappings, or vice versa. A joint recovery decision must fail closed on unknown mappings; specific cross-system checkpointing is absent.

## Reproducible failures to test

- Rotate Vault key after adapter reads latest but before HMAC generation; record native version and ensure it equals registry-bound version.
- Submit a version-prefixed MAC and raw suffix through verify; demonstrate only the selected canonical representation is accepted and wrong version fails.
- Set generation threshold to V2 and verification threshold to V1; demonstrate V1 cannot generate, V1 can verify and V2 can generate/verify. Then retire V1 in UDAS and confirm all UDAS instances deny despite Vault still allowing it.
- Deny `update`/config and key-management capabilities to runtime identity while allowing only required HMAC operations. Verify management identity is separately constrained and logged.
- Expire/revoke auth credentials during in-flight operations; test timeout/renewal failure, TLS name/CA failure, sealed/unavailable Vault and malformed responses.
- Restore Vault and PostgreSQL from mismatched points; ensure service remains blocked until mapping/recovery proof is valid.

## Required correction

Freeze one pinned compatibility profile and canonical persisted tag format; specify separate data-plane/control-plane identities and exact ACL paths; define create/rotate/retire recovery states including ambiguous timeouts. Run the conformance suite against the exact release and retain redacted requests, exact response strings, config, ACL tests and native-version mapping evidence. No conformance evidence currently exists. Gate B remains not satisfied.
