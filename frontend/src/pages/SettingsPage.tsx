import type { HealthCheckResult } from "../data/types";

export function SettingsPage({
  health,
  onRecheck,
}: {
  health: HealthCheckResult;
  onRecheck: () => void;
}) {
  return (
    <div className="page-body">
      <div className="page-header">
        <div>
          <div className="page-kicker">SECTION 08 / ENVIRONMENT</div>
          <h1 className="page-title">Settings</h1>
        </div>
        <button type="button" className="editorial-btn" onClick={onRecheck}>
          Recheck Backend Health
        </button>
      </div>

      <div className="detail-card">
        <div className="section-heading-row">
          <h2 className="section-display-title">ENVIRONMENT &amp; LICENSE</h2>
          <span className="section-fig">READ-ONLY</span>
        </div>
        <div className="mono" style={{ fontSize: 11, display: "grid", gap: 8 }}>
          <div><strong>EDITION:</strong> UDAS M1.5-R2 (NOT production-ready)</div>
          <div><strong>LICENSE:</strong> Proprietary Source-Available (see LICENSE &amp; docs/legal/)</div>
          <div><strong>BACKEND PROBE:</strong> {health.status.toUpperCase()} — {health.detail}</div>
          <div><strong>LAST CHECKED:</strong> {health.checkedAt}</div>
          <div><strong>GATE E:</strong> NOT AUTHORIZED</div>
          <div><strong>HISTORICAL FINDINGS:</strong> 23 v2.2 findings OPEN / NOT VERIFIED</div>
        </div>
      </div>

      <div className="detail-card">
        <div className="section-heading-row">
          <h2 className="section-display-title">PENDING CONFIGURATION</h2>
          <span className="section-fig">NOT IMPLEMENTED</span>
        </div>
        <ul className="mono" style={{ fontSize: 11, lineHeight: 1.8, margin: 0, paddingLeft: 18 }}>
          <li>Organization profile &amp; SSO defaults — NOT IMPLEMENTED</li>
          <li>PGR-003 natural credential expiry audit policy — PENDING OWNER APPROVAL</li>
          <li>DEC-11-01 rate-limiter budgets &amp; proxy CIDRs — PENDING OWNER APPROVAL</li>
          <li>DEC-13-01 admin MFA/WebAuthn &amp; session lifetimes — PENDING OWNER APPROVAL</li>
          <li>DEC-14-01 CORS origin allowlist &amp; TLS/mTLS profile — PENDING OWNER APPROVAL</li>
        </ul>
      </div>
    </div>
  );
}
