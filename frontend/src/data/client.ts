/**
 * Shared HTTP API client for UDAS frontend.
 *
 * Security invariants:
 * - Zero hardcoded hostnames/credentials; base URL comes strictly from VITE_API_BASE_URL or `/api`.
 * - Zero token storage in localStorage or sessionStorage.
 * - Zero silent fallback to demonstration data on failure.
 * - Zero accidental logging of sensitive payloads or tokens.
 * - Propagates safe client-generated X-Request-ID correlation header.
 */

export const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined) || "/api";

export interface SanitizedApiErrorBody {
  error?: {
    code?: string;
    message?: string;
  };
  correlation_id?: string;
}

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly correlationId: string | null;

  constructor(status: number, code: string, message: string, correlationId: string | null) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
    this.correlationId = correlationId;
  }
}

export function generateCorrelationId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `req-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

export async function apiGetJson<T>(
  path: string,
  options: { timeoutMs?: number } = {}
): Promise<{ data: T; correlationId: string | null; status: number }> {
  const timeoutMs = options.timeoutMs ?? 2500;
  const controller = new AbortController();
  const correlationId = generateCorrelationId();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetch(`${API_BASE}${path}`, {
      method: "GET",
      signal: controller.signal,
      headers: {
        Accept: "application/json",
        "X-Request-ID": correlationId,
      },
    });
    const responseCid = res.headers.get("X-Request-ID") ?? correlationId;
    if (!res.ok) {
      let code = `http_${res.status}`;
      let message = `Request failed with HTTP ${res.status}.`;
      try {
        const body = (await res.json()) as SanitizedApiErrorBody;
        if (body.error?.code) code = body.error.code;
        if (body.error?.message) message = body.error.message;
      } catch {
        // Keep safe generic error message when body is not JSON.
      }
      throw new ApiClientError(res.status, code, message, responseCid);
    }
    const data = (await res.json()) as T;
    return { data, correlationId: responseCid, status: res.status };
  } finally {
    window.clearTimeout(timer);
  }
}
