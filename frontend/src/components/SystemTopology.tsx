import { Building2, Database, KeyRound, Layers, ShieldCheck, ShieldAlert } from "lucide-react";
import type { LiveInfraState } from "../data/types";

export function SystemTopology({ pgStatus }: { pgStatus: LiveInfraState }) {
  const pgLabel = pgStatus === "online" ? "ONLINE" : pgStatus === "unavailable" ? "OFFLINE" : "UNCHECKED";
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14, marginTop: "auto", marginBottom: "auto" }}>
      {/* Top flow row */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr auto 1fr auto 1fr auto 1fr", alignItems: "center", gap: 6 }}>
        {[
          { label: "ORG", icon: Building2 },
          { label: "APPS", icon: Layers },
          { label: "CREDS", icon: KeyRound },
          { label: "VERIFY", icon: ShieldCheck },
        ].map((step, i) => {
          const Icon = step.icon;
          return (
            <div key={step.label} style={{ display: "contents" }}>
              <div
                style={{
                  border: "1.4px solid #141414",
                  background: "#f8f4ea",
                  padding: "8px 4px",
                  display: "flex",
                  flexDirection: "column",
                  alignItems: "center",
                  gap: 4,
                }}
              >
                <Icon size={17} strokeWidth={1.8} />
                <span className="mono" style={{ fontSize: 9, fontWeight: 600, letterSpacing: "0.06em" }}>
                  {step.label}
                </span>
              </div>
              {i < 3 && (
                <span className="mono" style={{ fontSize: 13, fontWeight: 700, color: "#141414" }}>
                  →
                </span>
              )}
            </div>
          );
        })}
      </div>

      {/* Connector bar */}
      <div style={{ borderTop: "1.2px dashed #5a554c", position: "relative", margin: "0 12%" }} />

      {/* Authority row */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: 8 }}>
        <div
          style={{
            border: "1.4px solid #141414",
            background: pgStatus === "online" ? "#f4d8d8" : "#f8f4ea",
            padding: "8px 7px",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <Database size={16} color={pgStatus === "online" ? "#d31d21" : "#141414"} />
            <strong className="mono" style={{ fontSize: 9.5 }}>POSTGRESQL</strong>
          </div>
          <div className="mono" style={{ fontSize: 8, color: "#5a554c", marginTop: 2 }}>(AUTHORITY)</div>
          <div className="mono" style={{ fontSize: 8.5, fontWeight: 700, marginTop: 4, color: pgStatus === "online" ? "#2c7a3f" : "#5a554c" }}>
            {pgStatus === "online" ? "✓ " : "○ "}
            {pgLabel}
          </div>
        </div>

        <div style={{ border: "1.2px dashed #141414", background: "#f8f4ea", padding: "8px 7px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <ShieldAlert size={16} />
            <strong className="mono" style={{ fontSize: 9.5 }}>VAULT</strong>
          </div>
          <div className="mono" style={{ fontSize: 8, color: "#5a554c", marginTop: 2 }}>(CRYPTO PROVIDER)</div>
          <div className="mono" style={{ fontSize: 8.5, fontWeight: 700, marginTop: 4, color: "#5a554c" }}>
            ○ PENDING
          </div>
        </div>

        <div style={{ border: "1.2px dashed #141414", background: "#f8f4ea", padding: "8px 7px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <Layers size={16} />
            <strong className="mono" style={{ fontSize: 9.5 }}>IRA</strong>
          </div>
          <div className="mono" style={{ fontSize: 8, color: "#5a554c", marginTop: 2 }}>(RECOVERY AUTH)</div>
          <div className="mono" style={{ fontSize: 8.5, fontWeight: 700, marginTop: 4, color: "#5a554c" }}>
            ○ PENDING
          </div>
        </div>
      </div>
    </div>
  );
}
