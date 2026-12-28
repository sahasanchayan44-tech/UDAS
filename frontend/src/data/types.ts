export type LiveInfraState = "online" | "unavailable" | "unchecked" | "pending";

export interface HealthCheckResult {
  status: LiveInfraState;
  source: "live_api" | "fallback";
  checkedAt: string;
  detail: string;
}

export interface DemoMetric {
  code: string;
  label: string;
  value: string;
  delta: string;
  deltaTone: "positive" | "neutral";
  bars: number[];
}

export interface DemoDispatch {
  id: string;
  time: string;
  title: string;
  meta: string;
  badge: "OK" | "PLAN" | "REVOKED" | "UPDATE";
  details: string;
  applicationRef: string;
  credentialRef: string;
}

export interface DemoApplication {
  id: string;
  slug: string;
  name: string;
  tenantSlug: string;
  clientType: "confidential" | "public";
  status: "active" | "disabled";
  authProfile: string;
  createdAt: string;
  activeCredentials: number;
}

export interface DemoCredential {
  id: string;
  publicIdPrefix: string;
  applicationSlug: string;
  scope: string;
  status: "active" | "suspended" | "revoked" | "expired" | "consumed";
  usage: string;
  expiresAt: string;
  policyVersion: string;
  keyVersion: string;
}

export interface DemoKeyRecord {
  id: string;
  scope: string;
  purpose: "bearer-verifier" | "application-auth";
  providerRef: string;
  nativeVersion: string;
  state: "active" | "verify_only" | "retired";
  epoch: number;
  changedAt: string;
}

export interface DemoPolicyRecord {
  id: string;
  name: string;
  scope: "global" | "application";
  version: string;
  ttlSeconds: string;
  secretBytes: string;
  usageLimit: string;
  rotationInterval: string;
  credentialGrace: string;
  keyGrace: string;
  status: "active" | "archived";
}
