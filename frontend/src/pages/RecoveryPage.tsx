export function RecoveryPage() {
  const stages = [
    ["S1", "Open pending gate & operation binding in PostgreSQL"],
    ["S2", "Record durable intent receipt in IRA (M1.6 pending)"],
    ["S3", "Commit PG state/outbox & state_committed evidence"],
    ["S4", "Record commit-association receipt in IRA (M1.6 pending)"],
    ["S5", "Finalize gate in PostgreSQL"],
    ["S6", "Report success / disclose one-time token"],
  ];

  return (
    <div className="page-body">
      <div className="page-header">
        <div>
          <div className="page-kicker">SECTION 07 / ANTI-ROLLBACK &amp; IRA</div>
          <h1 className="page-title">Recovery</h1>
        </div>
        <span className="status-pill pill-pending">IRA — NOT IMPLEMENTED (M1.6)</span>
      </div>

      <div className="notice-banner danger">
        <strong>HONEST STATUS:</strong> Logical <code>pg_dump</code>/<code>pg_restore</code> passed on PostgreSQL 17.12. Physical WAL archiving, PITR, IRA service deployment, and signing-key custody are <strong>NOT EXECUTED / NOT IMPLEMENTED</strong>.
      </div>

      <div className="detail-card">
        <div className="section-heading-row">
          <h2 className="section-display-title">S1–S6 PROTOCOL ARCHITECTURE</h2>
          <span className="section-fig">DEC-09 / DEC-16</span>
        </div>
        <div className="editorial-table-wrap">
          <table className="editorial-table">
            <thead>
              <tr>
                <th>Stage</th>
                <th>Approved Responsibility</th>
                <th>Implementation State</th>
              </tr>
            </thead>
            <tbody>
              {stages.map(([stage, desc]) => (
                <tr key={stage}>
                  <td className="mono"><strong>{stage}</strong></td>
                  <td>{desc}</td>
                  <td>
                    <span className={`status-pill ${stage === "S1" || stage === "S3" || stage === "S5" ? "pill-ok" : "pill-pending"}`}>
                      {stage === "S1" || stage === "S3" || stage === "S5" ? "PG SQL READY" : "M1.6 PENDING"}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
