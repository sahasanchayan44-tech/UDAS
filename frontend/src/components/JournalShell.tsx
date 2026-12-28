import { ReactNode } from "react";
import { NavLink, Link } from "react-router-dom";
import { Database, Layers, ShieldAlert } from "lucide-react";
import { DEMO_DISPATCHES } from "../data/demoData";
import type { HealthCheckResult } from "../data/types";
import { CredentialAnatomy } from "./CredentialAnatomy";
import { RiskSparkline } from "./Sparklines";

const NAV_ITEMS = [
  { num: "01", label: "CONTROL ROOM", to: "/control-room" },
  { num: "02", label: "APPLICATIONS", to: "/applications" },
  { num: "03", label: "CREDENTIALS", to: "/credentials" },
  { num: "04", label: "KEY WORKSHOP", to: "/key-workshop" },
  { num: "05", label: "POLICIES", to: "/policies" },
  { num: "06", label: "EVENT LEDGER", to: "/event-ledger" },
  { num: "07", label: "RECOVERY", to: "/recovery" },
  { num: "08", label: "SETTINGS", to: "/settings" },
];

function badgeClass(badge: "OK" | "PLAN" | "REVOKED" | "UPDATE") {
  if (badge === "OK") return "status-pill pill-ok";
  if (badge === "PLAN") return "status-pill pill-plan";
  if (badge === "REVOKED") return "status-pill pill-revoked";
  return "status-pill pill-update";
}

export function JournalShell({
  editionLabel,
  footerTitle,
  health,
  children,
}: {
  editionLabel: string;
  footerTitle: string;
  health: HealthCheckResult;
  children: ReactNode;
}) {
  const pgPillClass =
    health.status === "online"
      ? "status-pill pill-ok"
      : health.status === "unavailable"
      ? "status-pill pill-revoked"
      : "status-pill pill-pending";
  const pgPillText =
    health.status === "online"
      ? "ONLINE"
      : health.status === "unavailable"
      ? "OFFLINE"
      : "UNCHECKED";

  return (
    <div className="desk-wrapper">
      <div className="broadsheet">
        {/* LEFT COLUMN */}
        <aside className="col-left" aria-label="Primary navigation">
          <div className="brand-lockup">
            <div className="brand-top">
              <svg viewBox="0 0 36 32" width="32" height="28" aria-hidden="true">
                <path d="M4 2 L12 2 L12 20 Q12 24 18 24 Q24 24 24 20 L24 2 L32 2 L32 20 Q32 30 18 30 Q4 30 4 20 Z" fill="#d31d21" />
                <path d="M10 2 L15 2 L15 19 Q15 22 18 22 Q21 22 21 19 L21 2 L26 2 L26 19 Q26 26 18 26 Q10 26 10 19 Z" fill="#f3ede0" />
              </svg>
              <span className="brand-wordmark">UDAS</span>
            </div>
            <div className="brand-sub">
              UNIVERSAL DYNAMIC
              <br />
              AUTHENTICATION SYSTEM
            </div>
          </div>

          <div className="edition-ribbon">
            <span>{editionLabel}</span>
            <span>v1.5-R2</span>
          </div>

          <nav className="side-nav" aria-label="Sections">
            {NAV_ITEMS.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                className={({ isActive }) => (isActive ? "active" : "")}
              >
                <span className="nav-num">{item.num}</span>
                <span>{item.label}</span>
              </NavLink>
            ))}
          </nav>

          <CredentialAnatomy />

          <div className="left-footer">
            <div className="left-footer-title">
              {footerTitle}
              <span className="left-footer-hatch">///</span>
            </div>
            <div className="left-footer-sub">UDAS / SECURITY JOURNAL</div>
          </div>
        </aside>

        {/* CENTER COLUMN */}
        <main className="col-center">
          <div className="demo-strip" role="status">
            <span>
              <strong>DEMO DATA</strong> — Fictional records for UI inspection. Not live auth traffic.
            </span>
            <span>NOT PRODUCTION-READY</span>
          </div>
          {children}
        </main>

        {/* RIGHT COLUMN */}
        <aside className="col-right" aria-label="Security dispatch and infrastructure status">
          <div className="journal-masthead">The UDAS Security Journal</div>

          <div className="env-card">
            <div className="env-row">
              <span className="env-local">
                <span className="env-dot" />
                LOCAL / DEV
              </span>
              <span className="env-version">M1.5-R2</span>
            </div>
            <div className="env-sub-row">
              <div>
                RUNTIME FOUNDATION
                <br />
                POSTGRESQL 17.12 · VALIDATED
              </div>
              <span className="env-hatch" aria-hidden="true">////</span>
            </div>
          </div>

          <section className="right-section">
            <div className="section-heading-row">
              <h2 className="section-display-title">LATEST DISPATCHES.</h2>
            </div>
            <ul className="dispatch-list">
              {DEMO_DISPATCHES.map((d) => (
                <li className="dispatch-item" key={d.id}>
                  <span className="dispatch-dot" aria-hidden="true" />
                  <div>
                    <div>
                      <span className="dispatch-time">{d.time}</span>
                      <span className="dispatch-title">{d.title}</span>
                    </div>
                    <div className="dispatch-meta">{d.meta}</div>
                  </div>
                  <span className={badgeClass(d.badge)}>{d.badge}</span>
                </li>
              ))}
            </ul>
            <Link to="/event-ledger" className="dispatch-more">
              → VIEW FULL EVENT LEDGER
            </Link>
          </section>

          <section className="right-section">
            <div className="section-heading-row">
              <h2 className="section-display-title">INFRASTRUCTURE STATUS.</h2>
            </div>
            <div className="infra-list">
              <div className="infra-card" title={health.detail}>
                <div className={`infra-icon-box ${health.status === "online" ? "online" : ""}`}>
                  <Database size={16} />
                </div>
                <div>
                  <div className="infra-name">PostgreSQL 17.12</div>
                  <div className="infra-desc">Authentication State Authority</div>
                </div>
                <span className={pgPillClass}>{pgPillText}</span>
              </div>

              <div className="infra-card">
                <div className="infra-icon-box">
                  <ShieldAlert size={16} />
                </div>
                <div>
                  <div className="infra-name">HashiCorp Vault</div>
                  <div className="infra-desc">Cryptographic Provider (Transit)</div>
                </div>
                <span className="status-pill pill-pending">PENDING</span>
              </div>

              <div className="infra-card">
                <div className="infra-icon-box">
                  <Layers size={16} />
                </div>
                <div>
                  <div className="infra-name">IRA</div>
                  <div className="infra-desc">Independent Recovery Authority</div>
                </div>
                <span className="status-pill pill-pending">PENDING</span>
              </div>
            </div>
          </section>

          <section className="risk-section">
            <div className="section-heading-row">
              <h2 className="section-display-title">RISK INDEX.</h2>
            </div>
            <div className="risk-row">
              <div>
                <div className="risk-word">LOW</div>
                <div className="risk-delta">↓ -12% (demo)</div>
              </div>
              <RiskSparkline />
            </div>
          </section>
        </aside>
      </div>
    </div>
  );
}
