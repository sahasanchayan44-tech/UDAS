import { ApiClientError, apiGetJson } from "./client";
import type { HealthCheckResult } from "./types";

interface ReadinessPayload {
  status?: string;
  database?: string;
}

/**
 * Probes the real M1.5-R1 FastAPI `GET /health/ready` endpoint.
 * Never fabricates an ONLINE state: returns `unavailable` or `unchecked`
 * when the backend is unreachable or unhealthy.
 */
export async function checkBackendReadiness(): Promise<HealthCheckResult> {
  const checkedAt = new Date().toISOString();
  try {
    const { data, correlationId } = await apiGetJson<ReadinessPayload>("/health/ready", {
      timeoutMs: 2200,
    });
    if (data.status === "ready" && data.database === "up") {
      return {
        status: "online",
        source: "live_api",
        checkedAt,
        detail: `Verified via GET /health/ready (cid: ${correlationId ?? "n/a"})`,
      };
    }
    return {
      status: "unavailable",
      source: "live_api",
      checkedAt,
      detail: "GET /health/ready reported non-ready status",
    };
  } catch (err) {
    if (err instanceof ApiClientError) {
      return {
        status: "unavailable",
        source: "live_api",
        checkedAt,
        detail: `GET /health/ready returned HTTP ${err.status} (${err.code})`,
      };
    }
    return {
      status: "unchecked",
      source: "fallback",
      checkedAt,
      detail: "Runtime API not reachable in this browser session",
    };
  }
}
