# Cryptographic Review

## Bearer entropy and token parsing

The v2 architecture consistently treats the secret as raw OS-CSPRNG bytes, with 16–32 bytes and a 32-byte default. It correctly excludes the public ID from authentication entropy, prohibits composition rules and requires canonical unpadded Base64url decode/re-encode checks. The `b1` wire-format marker is not a key version. These choices are coherent at the proposal level.

Remaining work: no implementation proves the OS CSPRNG API, exact byte counts, canonical parser behavior or secret non-retention. The token parser must reject nonzero unused trailing bits by decode/re-encode equality and must cap input before allocation/logging. AT-01/02 specify evidence, not results. Public-ID collision retry needs a fixed bound and explicit fail behavior (the older spec says regenerate/retry without consistently fixing the bound).

## HMAC construction and verifier handling

The newer cryptographic architecture gives domain-separated, length-delimited bearer and app-auth messages and requires complete 32-byte HMAC-SHA-256 tags. It calls for immutable UDAS key ID and native provider version, exact raw message bytes, and no “latest” lookup. This resolves the conceptual ambiguity identified in V2-VAULT-02.

It is not yet technically validated: no independently reproduced vectors or pinned provider transcript exists. Provider strings and version prefixes remain explicitly unknown. Clarify whether comparison always happens provider-side or whether any adapter retrieves/handles computed tag bytes; if local comparison is used, identify the constant-time primitive and ensure equal length is checked before comparison. Define canonical byte-to-provider-text decoding (including padding and accepted alphabet) in the pinned adapter profile. AT-04/18 need positive and mutation vectors for tenant, app, credential ID, purpose, key ID/version and tag length.

No plaintext bearer token, application secret, HMAC input, or recoverable bearer secret should enter DB, Redis, audit, logs, traces, crash artifacts or idempotency records. Documentation states that requirement, but no inventory or scanner results exist. Token and app secret are necessarily present in process memory during authentication; the threat model openly accepts runtime compromise as a KMS-oracle and response-forgery risk.

## Key separation and entropy claims

Purpose-specific HMAC keys are required; HKDF is not M1 default. There is no evidence that provider key naming/scope and workload identities enforce purpose separation. Randomness quality must be established by OS-source inspection and platform assumptions, not a statistical test. Proposed acceptance language is sound on that distinction.

## Cryptographic residual risks

- Provider conformance, exact Vault HMAC output representation and native version selection are unproven.
- Full runtime compromise allows oracle use and forged API results despite non-exportable keys.
- Emergency provider threshold behavior may retire a range of native versions, creating broad availability impact; logical registry fencing is not a substitute for validating provider reconciliation.
- The app-auth protocol uses a static 32-byte secret and is replayable when captured before TLS termination; TLS termination and workload isolation remain deployment dependencies.
- No key custody, backup, recovery, rotation operator or cryptoperiod profile has been selected.

## Required evidence

Pinned provider build/config and ACL digest; independent known-answer vectors over exact bytes; parser fuzz/canonicality corpus; exact stored verifier bytes and version reference; denied malformed/mismatched versions; data-plane ACL negative probes; secret sink inventory; and runtime-compromise demonstration. Until then cryptographic assurance is documentation-only.
