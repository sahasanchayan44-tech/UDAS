# 11 — Release Security Policy Proposal

**Status:** Recommended defaults, not owner-approved policy. Do not release based on this text alone.

## Build inventory and scans

- Produce an SPDX JSON SBOM (recommended profile: SPDX 2.3) for every release artifact and its direct/transitive runtime dependencies. Generate from the exact release build inputs, include artifact digest, retain immutable copy. If tool cannot represent a component, document exception.
- Scan source and built artifact for vulnerabilities using at least one maintained dependency scanner and a CISA Known Exploited Vulnerabilities feed snapshot recorded in CI. Record tool version, database timestamp, artifact digest and results.
- Run secret scanning on source, history where available, build logs and artifact contents. Any credential or private key finding blocks release; false positives require documented review.
- Unknown/unmaintained dependency, unsupported runtime or missing license metadata blocks until resolved or time-limited exception approved.

## Proposed vulnerability thresholds

Recommended default:

- Block any vulnerability listed in the current CISA KEV catalog.
- Block Critical (CVSS 9.0+) findings in shipped runtime dependency or artifact.
- Block High (CVSS 7.0–8.9) when reachable/exploitable in product path; if reachability cannot be established, treat as blocking until reviewed.
- Medium/Low tracked with remediation due dates; actively exploited/security advisory evidence can raise severity.
- Exceptions need security-owner approval, affected digest, analysis, compensating controls, issue owner and expiry no longer than 30 days; no exception for embedded secrets or invalid signatures. KEV exception prohibited by default; owner could only override through explicit governance record.

Thresholds/exception period are proposals and require owner approval. Scanner output is not a proof of absence of vulnerabilities.

## License policy proposal

Use an owner-approved allowlist for direct/transitive licenses. Unknown, missing, incompatible or prohibited license blocks release until legal review. Publish attribution/notice obligations. No exact allowlist is assumed here; this is owner/legal decision.

## Artifact signature and provenance

- Sign immutable release artifact digest in a controlled build identity. Recommended approach: owner-controlled signing identity with protected root and documented online signer rotation; exact Sigstore/key-based mechanism remains owner selection.
- Generate signed provenance binding source repository/commit, build workflow identity, builder, dependencies/materials, parameters, artifact digest and SBOM digest. Recommended content is in-toto/SLSA-compatible provenance; exact format/level and verifier must be pinned.
- At deployment, verify signature over exact artifact digest, signer identity against pinned trust roots/identity constraints, provenance source/ref/workflow/materials, SBOM digest and release authorization. Reject unsigned/wrong signer/mismatched digest/stale or invalid provenance.
- Signing keys and trust roots are never stored in application image. Rotation publishes old/new trust overlap with authenticated transition and rollback prevention. Revoke compromised signer and block artifacts signed only by it.
- Retain immutable SBOM, scan reports, signature/provenance, exceptions, release approval and deployment verification results for owner-selected retention.

## Ownership and acceptance

Owner must select SBOM/scan tools, license allowlist, signer mechanism/trust roots, provenance predicate, exception authority, retention and deployment verifier. Recommended settings above are not approvals.

AT-24 must test clean artifact plus KEV, critical/high reachable dependency, prohibited/unknown license, embedded secret, wrong signer, signature digest mismatch, absent/tampered provenance, missing SBOM and expired exception fixtures. No pipeline was run.
