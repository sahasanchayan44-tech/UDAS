import { useMemo, useState } from "react";
import { DEMO_APPLICATIONS } from "../data/demoData";
import type { DemoApplication } from "../data/types";

export function ApplicationsPage() {
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<DemoApplication | null>(DEMO_APPLICATIONS[0]);

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return DEMO_APPLICATIONS;
    return DEMO_APPLICATIONS.filter(
      (a) =>
        a.slug.toLowerCase().includes(q) ||
        a.name.toLowerCase().includes(q) ||
        a.tenantSlug.toLowerCase().includes(q)
    );
  }, [query]);

  return (
    <div className="page-body">
      <div className="page-header">
        <div>
          <div className="page-kicker">SECTION 02 / REGISTRY</div>
          <h1 className="page-title">Applications</h1>
        </div>
        <div className="toolbar">
          <input
            className="editorial-input"
            placeholder="Filter slug or tenant..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Filter applications"
          />
        </div>
      </div>

      <div className="notice-banner">
        <strong>BACKEND NOTE:</strong> Application management HTTP routes are not yet exposed by M1.5-R2. Showing clearly labelled demonstration records.
      </div>

      <div className="editorial-table-wrap">
        <table className="editorial-table">
          <thead>
            <tr>
              <th>Slug / ID</th>
              <th>Name</th>
              <th>Tenant</th>
              <th>Profile</th>
              <th>Status</th>
              <th>Creds</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((app) => (
              <tr
                key={app.id}
                onClick={() => setSelected(app)}
                style={{ cursor: "pointer", background: selected?.id === app.id ? "#efe7d6" : undefined }}
              >
                <td className="mono">
                  <strong>{app.slug}</strong>
                  <div style={{ fontSize: 10, color: "#5a554c" }}>{app.id}</div>
                </td>
                <td>{app.name}</td>
                <td className="mono">{app.tenantSlug}</td>
                <td className="mono">{app.authProfile}</td>
                <td>
                  <span className={`status-pill ${app.status === "active" ? "pill-ok" : "pill-revoked"}`}>
                    {app.status}
                  </span>
                </td>
                <td className="mono">{app.activeCredentials.toLocaleString()}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {selected && (
        <div className="detail-card">
          <div className="section-heading-row">
            <h2 className="section-display-title">APPLICATION DETAIL — {selected.slug}</h2>
            <span className="section-fig">DEMO RECORD</span>
          </div>
          <div className="mono" style={{ fontSize: 11, display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 10 }}>
            <div><strong>ID:</strong> {selected.id}</div>
            <div><strong>TENANT:</strong> {selected.tenantSlug}</div>
            <div><strong>CLIENT TYPE:</strong> {selected.clientType}</div>
            <div><strong>CREATED:</strong> {selected.createdAt}</div>
            <div><strong>AUTH PROFILE:</strong> {selected.authProfile}</div>
            <div><strong>ACTIVE CREDS:</strong> {selected.activeCredentials.toLocaleString()}</div>
          </div>
        </div>
      )}
    </div>
  );
}
