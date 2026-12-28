import { DEMO_KEYS } from "../data/demoData";

export function KeyWorkshopPage() {
  return (
    <div className="page-body">
      <div className="page-header">
        <div>
          <div className="page-kicker">SECTION 04 / CRYPTOGRAPHIC REGISTRY</div>
          <h1 className="page-title">Key Workshop</h1>
        </div>
        <span className="status-pill pill-pending">VAULT TRANSIT — PENDING (M1.6)</span>
      </div>

      <div className="notice-banner">
        <strong>DEC-07 AUTHORITY SPLIT:</strong> PostgreSQL holds logical key state &amp; monotonic <code>registry_epoch</code>; HashiCorp Vault Transit (Mode A) is pending integration. Raw key material is never exported or displayed.
      </div>

      <div className="editorial-table-wrap">
        <table className="editorial-table">
          <thead>
            <tr>
              <th>Key ID</th>
              <th>Purpose</th>
              <th>Scope</th>
              <th>Provider Ref</th>
              <th>Ver</th>
              <th>State</th>
              <th>Epoch</th>
            </tr>
          </thead>
          <tbody>
            {DEMO_KEYS.map((k) => (
              <tr key={k.id}>
                <td className="mono"><strong>{k.id}</strong></td>
                <td className="mono">{k.purpose}</td>
                <td className="mono" style={{ fontSize: 10 }}>{k.scope}</td>
                <td className="mono" style={{ fontSize: 10 }}>{k.providerRef}</td>
                <td className="mono">v{k.nativeVersion}</td>
                <td>
                  <span
                    className={`status-pill ${
                      k.state === "active"
                        ? "pill-ok"
                        : k.state === "verify_only"
                        ? "pill-plan"
                        : "pill-pending"
                    }`}
                  >
                    {k.state}
                  </span>
                </td>
                <td className="mono">{k.epoch}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
