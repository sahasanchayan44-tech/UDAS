import { useMemo, useState } from "react";
import { DEMO_CREDENTIALS } from "../data/demoData";
import type { DemoCredential } from "../data/types";

export function CredentialsPage() {
  const [statusFilter, setStatusFilter] = useState("all");
  const [selected, setSelected] = useState<DemoCredential | null>(DEMO_CREDENTIALS[0]);
  const [confirmAction, setConfirmAction] = useState<"suspend" | "revoke" | null>(null);

  const rows = useMemo(() => {
    if (statusFilter === "all") return DEMO_CREDENTIALS;
    return DEMO_CREDENTIALS.filter((c) => c.status === statusFilter);
  }, [statusFilter]);

  function statusClass(s: DemoCredential["status"]) {
    if (s === "active") return "status-pill pill-ok";
    if (s === "suspended") return "status-pill pill-plan";
    if (s === "revoked") return "status-pill pill-revoked";
    return "status-pill pill-pending";
  }

  return (
    <div className="page-body">
      <div className="page-header">
        <div>
          <div className="page-kicker">SECTION 03 / LIFECYCLE</div>
          <h1 className="page-title">Credentials</h1>
        </div>
        <div className="toolbar">
          <select
            className="editorial-select"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="Filter credentials by status"
          >
            <option value="all">All statuses</option>
            <option value="active">Active</option>
            <option value="suspended">Suspended</option>
            <option value="revoked">Revoked</option>
            <option value="expired">Expired</option>
            <option value="consumed">Consumed</option>
          </select>
        </div>
      </div>

      <div className="notice-banner">
        <strong>SECURITY BOUNDARY:</strong> Plaintext bearer secrets are never persisted or displayed. Destructive actions require control-plane HTTP APIs (not yet wired).
      </div>

      <div className="editorial-table-wrap">
        <table className="editorial-table">
          <thead>
            <tr>
              <th>Reference</th>
              <th>App</th>
              <th>Status</th>
              <th>Usage</th>
              <th>Expires</th>
              <th>Key Ver</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((c) => (
              <tr
                key={c.id}
                onClick={() => {
                  setSelected(c);
                  setConfirmAction(null);
                }}
                style={{ cursor: "pointer", background: selected?.id === c.id ? "#efe7d6" : undefined }}
              >
                <td className="mono">
                  <strong>{c.id}</strong>
                  <div style={{ fontSize: 10, color: "#5a554c" }}>{c.publicIdPrefix}</div>
                </td>
                <td className="mono">{c.applicationSlug}</td>
                <td><span className={statusClass(c.status)}>{c.status}</span></td>
                <td className="mono">{c.usage}</td>
                <td className="mono">{c.expiresAt}</td>
                <td className="mono">{c.keyVersion}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {selected && (
        <div className="detail-card">
          <div className="section-heading-row">
            <h2 className="section-display-title">CREDENTIAL — {selected.id}</h2>
            <span className="section-fig">NO SECRETS EXPOSED</span>
          </div>
          <div className="mono" style={{ fontSize: 11, display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 8, marginBottom: 12 }}>
            <div><strong>SCOPE:</strong> {selected.scope}</div>
            <div><strong>POLICY:</strong> {selected.policyVersion}</div>
            <div><strong>KEY:</strong> {selected.keyVersion}</div>
            <div><strong>USAGE:</strong> {selected.usage}</div>
          </div>
          <div className="toolbar">
            <button type="button" className="editorial-btn" onClick={() => setConfirmAction("suspend")}>
              Suspend (Disabled — Backend Pending)
            </button>
            <button type="button" className="editorial-btn danger" onClick={() => setConfirmAction("revoke")}>
              Revoke (Disabled — Backend Pending)
            </button>
          </div>
          {confirmAction && (
            <div className="notice-banner danger" style={{ marginTop: 10 }}>
              <strong>ACTION NOT AVAILABLE:</strong> Control-plane <code>s3_credential_{confirmAction}</code> HTTP endpoints are not exposed yet. No fake mutation was performed.
            </div>
          )}
        </div>
      )}
    </div>
  );
}
