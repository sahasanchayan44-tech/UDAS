import { useState } from "react";
import { DEMO_DISPATCHES } from "../data/demoData";

export function EventLedgerPage() {
  const [expandedId, setExpandedId] = useState<string | null>(DEMO_DISPATCHES[0].id);

  return (
    <div className="page-body">
      <div className="page-header">
        <div>
          <div className="page-kicker">SECTION 06 / CHRONOLOGICAL AUDIT</div>
          <h1 className="page-title">Event Ledger</h1>
        </div>
        <span className="status-pill pill-pending">EXPORTER RUNTIME PENDING</span>
      </div>

      <div className="notice-banner">
        <strong>CLASS-A AUDIT BOUNDARY:</strong> Ordinary transactional <code>audit_events</code> / <code>audit_outbox</code> are distinct from the Independent Recovery Authority (IRA) and never authorize restore. No secrets or personal data appear below.
      </div>

      <div className="editorial-table-wrap">
        <table className="editorial-table">
          <thead>
            <tr>
              <th>Time (UTC)</th>
              <th>Event Type</th>
              <th>Application</th>
              <th>Credential</th>
              <th>Outcome</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            {DEMO_DISPATCHES.map((e) => (
              <>
                <tr key={e.id}>
                  <td className="mono">{e.time}</td>
                  <td className="mono"><strong>{e.title}</strong></td>
                  <td className="mono">{e.applicationRef}</td>
                  <td className="mono">{e.credentialRef}</td>
                  <td>
                    <span className={`status-pill ${e.badge === "OK" ? "pill-ok" : e.badge === "PLAN" ? "pill-plan" : e.badge === "REVOKED" ? "pill-revoked" : "pill-update"}`}>
                      {e.badge}
                    </span>
                  </td>
                  <td>
                    <button
                      type="button"
                      className="editorial-btn"
                      onClick={() => setExpandedId(expandedId === e.id ? null : e.id)}
                    >
                      {expandedId === e.id ? "Hide" : "Inspect"}
                    </button>
                  </td>
                </tr>
                {expandedId === e.id && (
                  <tr key={`${e.id}-detail`}>
                    <td colSpan={6} style={{ background: "#efe7d6" }} className="mono">
                      <strong>{e.id}:</strong> {e.details}
                    </td>
                  </tr>
                )}
              </>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
