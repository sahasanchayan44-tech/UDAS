import type {
  DemoApplication,
  DemoCredential,
  DemoDispatch,
  DemoKeyRecord,
  DemoMetric,
  DemoPolicyRecord,
} from "./types";

/**
 * CLEARLY LABELLED DEMONSTRATION DATA ONLY.
 * Never represents real users, live authentication traffic, or production keys.
 * All secret values, bearer secrets, and HMAC materials are intentionally omitted.
 */

export const DEMO_METRICS: DemoMetric[] = [
  {
    code: "A",
    label: "APPLICATIONS",
    value: "12",
    delta: "+3 demo",
    deltaTone: "positive",
    bars: [22, 30, 28, 38, 36, 48, 56, 72, 68, 86],
  },
  {
    code: "B",
    label: "ACTIVE CREDENTIALS",
    value: "48,392",
    delta: "+6.2%",
    deltaTone: "positive",
    bars: [26, 34, 40, 38, 46, 52, 50, 62, 70, 88],
  },
  {
    code: "C",
    label: "KEY VERSIONS",
    value: "19",
    delta: "+1",
    deltaTone: "positive",
    bars: [18, 22, 22, 28, 32, 34, 44, 52, 64, 78],
  },
  {
    code: "D",
    label: "VERIFICATIONS (24H)",
    value: "2.14M",
    delta: "+12.8%",
    deltaTone: "positive",
    bars: [20, 28, 32, 42, 40, 56, 62, 74, 80, 95],
  },
];

export const DEMO_LIFECYCLE = [
  { label: "Active", pct: 82.4, color: "#d31d21" },
  { label: "Suspended", pct: 4.1, color: "#e8b730" },
  { label: "Revoked", pct: 3.7, color: "#141414" },
  { label: "Expired", pct: 7.9, color: "#f8f4ea" },
  { label: "Consumed", pct: 1.9, color: "#d6cebc" },
];

export const DEMO_DISPATCHES: DemoDispatch[] = [
  {
    id: "evt_demo_01",
    time: "10:42:18",
    title: "CREDENTIAL ISSUED",
    meta: "app: galla-pos · id: cred_872a...d91e",
    badge: "OK",
    applicationRef: "galla-pos",
    credentialRef: "cred_872a...d91e",
    details: "Demo record only. Full S1-S5 gate sequence; plaintext token disclosed once at S6 and never persisted.",
  },
  {
    id: "evt_demo_02",
    time: "10:41:03",
    title: "CREDENTIAL VERIFIED",
    meta: "app: maverick-web · id: cred_4c1b...92aa",
    badge: "OK",
    applicationRef: "maverick-web",
    credentialRef: "cred_4c1b...92aa",
    details: "Demo record only. Constant-time bearer-verifier v1 check outside DB row locks.",
  },
  {
    id: "evt_demo_03",
    time: "10:36:27",
    title: "ROTATION SCHEDULED",
    meta: "app: atlas-core · key: kv_003 · at: +24h",
    badge: "PLAN",
    applicationRef: "atlas-core",
    credentialRef: "cred_rot_003",
    details: "Demo record only. Uses udas-rotation-v1 idempotency profile; runtime scheduler not yet implemented.",
  },
  {
    id: "evt_demo_04",
    time: "10:30:11",
    title: "CREDENTIAL REVOKED",
    meta: "app: lifeos-api · id: cred_9d7e...11bf",
    badge: "REVOKED",
    applicationRef: "lifeos-api",
    credentialRef: "cred_9d7e...11bf",
    details: "Demo record only. Terminal state transition enforced by control-plane s3_credential_revoke.",
  },
  {
    id: "evt_demo_05",
    time: "10:21:09",
    title: "POLICY UPDATED",
    meta: "policy: default-auth · v: 1.4.0",
    badge: "UPDATE",
    applicationRef: "default-auth",
    credentialRef: "n/a",
    details: "Demo record only. Immutable policy snapshot digest recorded on policy_versions.",
  },
];

export const DEMO_APPLICATIONS: DemoApplication[] = [
  { id: "app_demo_01", slug: "galla-pos", name: "Galla POS Terminal", tenantSlug: "tenant-alpha", clientType: "confidential", status: "active", authProfile: "bearer-verifier v1", createdAt: "2026-12-12", activeCredentials: 14210 },
  { id: "app_demo_02", slug: "maverick-web", name: "Maverick Web Client", tenantSlug: "tenant-alpha", clientType: "public", status: "active", authProfile: "bearer-verifier v1", createdAt: "2026-12-14", activeCredentials: 19880 },
  { id: "app_demo_03", slug: "atlas-core", name: "Atlas Core Services", tenantSlug: "tenant-beta", clientType: "confidential", status: "active", authProfile: "bearer-verifier v1", createdAt: "2026-12-18", activeCredentials: 8422 },
  { id: "app_demo_04", slug: "lifeos-api", name: "LifeOS API Gateway", tenantSlug: "tenant-beta", clientType: "confidential", status: "disabled", authProfile: "bearer-verifier v1", createdAt: "2026-12-20", activeCredentials: 0 },
];

export const DEMO_CREDENTIALS: DemoCredential[] = [
  { id: "cred_872a_d91e", publicIdPrefix: "udas_b1_A9xK..._••••", applicationSlug: "galla-pos", scope: "application", status: "active", usage: "14 / unlimited", expiresAt: "2027-01-12 00:00Z", policyVersion: "v1.4.0", keyVersion: "kv_003 (v1)" },
  { id: "cred_4c1b_92aa", publicIdPrefix: "udas_b1_Qm2R..._••••", applicationSlug: "maverick-web", scope: "application", status: "consumed", usage: "1 / 1 (single-use)", expiresAt: "2026-12-29 12:00Z", policyVersion: "v1.4.0", keyVersion: "kv_002 (v1)" },
  { id: "cred_9d7e_11bf", publicIdPrefix: "udas_b1_Zp8L..._••••", applicationSlug: "lifeos-api", scope: "application", status: "revoked", usage: "3 / 10", expiresAt: "2027-01-05 00:00Z", policyVersion: "v1.2.1", keyVersion: "kv_001 (v1)" },
  { id: "cred_7b2f_55ca", publicIdPrefix: "udas_b1_Hn4V..._••••", applicationSlug: "atlas-core", scope: "application", status: "suspended", usage: "22 / unlimited", expiresAt: "2027-02-01 00:00Z", policyVersion: "v1.3.0", keyVersion: "kv_003 (v1)" },
  { id: "cred_1f0a_88de", publicIdPrefix: "udas_b1_Wr6T..._••••", applicationSlug: "galla-pos", scope: "application", status: "expired", usage: "89 / unlimited", expiresAt: "2026-12-20 00:00Z", policyVersion: "v1.1.0", keyVersion: "kv_001 (v1)" },
];

export const DEMO_KEYS: DemoKeyRecord[] = [
  { id: "kv_003", scope: "application:tenant-alpha:galla-pos", purpose: "bearer-verifier", providerRef: "vault:transit:udas-kv_003", nativeVersion: "1", state: "active", epoch: 1, changedAt: "2026-12-26 09:00Z" },
  { id: "kv_002", scope: "application:tenant-alpha:maverick-web", purpose: "bearer-verifier", providerRef: "vault:transit:udas-kv_002", nativeVersion: "1", state: "verify_only", epoch: 2, changedAt: "2026-12-24 14:15Z" },
  { id: "kv_001", scope: "application:tenant-beta:atlas-core", purpose: "bearer-verifier", providerRef: "vault:transit:udas-kv_001", nativeVersion: "1", state: "retired", epoch: 3, changedAt: "2026-12-21 18:30Z" },
  { id: "kv_aa_01", scope: "application:tenant-alpha:galla-pos", purpose: "application-auth", providerRef: "vault:transit:udas-kv_aa_01", nativeVersion: "1", state: "active", epoch: 1, changedAt: "2026-12-22 11:00Z" },
];

export const DEMO_POLICIES: DemoPolicyRecord[] = [
  { id: "pol_01", name: "default-auth", scope: "global", version: "v1.4.0", ttlSeconds: "PENDING (config)", secretBytes: "32 bytes (16–32 allowed)", usageLimit: "Bounded or single-use", rotationInterval: "Owner config required", credentialGrace: "0s (zero-overlap) / finite", keyGrace: "Separate DEC-08 field", status: "active" },
  { id: "pol_02", name: "galla-pos-bearer", scope: "application", version: "v1.4.0", ttlSeconds: "3600s (demo)", secretBytes: "32 bytes", usageLimit: "Unlimited", rotationInterval: "1800s (demo)", credentialGrace: "0s (zero-overlap)", keyGrace: "300s (demo)", status: "active" },
  { id: "pol_03", name: "single-use-exchange", scope: "application", version: "v1.2.0", ttlSeconds: "300s (demo)", secretBytes: "32 bytes", usageLimit: "1 (single-use)", rotationInterval: "Disabled", credentialGrace: "n/a", keyGrace: "300s (demo)", status: "archived" },
];
