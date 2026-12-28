import { DEMO_POLICIES } from "../data/demoData";

export function PoliciesPage() {
  return (
    <div className="page-body">
      <div className="page-header">
        <div>
          <div className="page-kicker">SECTION 05 / RULE SHEETS</div>
          <h1 className="page-title">Policies</h1>
        </div>
        <span className="status-pill pill-plan">DEC-11/13/14 PENDING</span>
      </div>

      <div className="notice-banner">
        <strong>NO INVENTED DEFAULTS:</strong> Numeric rate-limit budgets, admin session lifetimes, proxy CIDRs, and CORS allowlists remain pending owner approval (see <code>doc 38</code>).
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        {DEMO_POLICIES.map((p) => (
          <article className="detail-card" key={p.id}>
            <div className="section-heading-row">
              <h2 className="section-display-title">
                {p.name} — {p.version}
              </h2>
              <span className={`status-pill ${p.status === "active" ? "pill-ok" : "pill-pending"}`}>
                {p.scope} / {p.status}
              </span>
            </div>
            <div className="mono" style={{ fontSize: 11, display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))", gap: 8 }}>
              <div><strong>TTL:</strong> {p.ttlSeconds}</div>
              <div><strong>SECRET LENGTH:</strong> {p.secretBytes}</div>
              <div><strong>USAGE LIMIT:</strong> {p.usageLimit}</div>
              <div><strong>ROTATION INTERVAL:</strong> {p.rotationInterval}</div>
              <div><strong>CREDENTIAL GRACE:</strong> {p.credentialGrace}</div>
              <div><strong>KEY-ROTATION GRACE:</strong> {p.keyGrace}</div>
            </div>
          </article>
        ))}
      </div>
    </div>
  );
}
