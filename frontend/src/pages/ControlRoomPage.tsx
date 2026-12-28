import { DEMO_METRICS } from "../data/demoData";
import type { LiveInfraState } from "../data/types";
import { LifecycleDonut } from "../components/LifecycleDonut";
import { SparklineBars } from "../components/Sparklines";
import { SystemTopology } from "../components/SystemTopology";
import { WorldMapGlobe } from "../components/WorldMapGlobe";

export function ControlRoomPage({ pgStatus }: { pgStatus: LiveInfraState }) {
  return (
    <>
      <section className="hero-band">
        <div className="globe-layer">
          <WorldMapGlobe variant="top" />
        </div>

        <div className="hero-top-meta">
          <span className="issue-tag">VOL. 01 / ISSUE 001</span>
          <div className="issue-sub">
            AUTHENTICATION
            <br />
            INFRASTRUCTURE
            <br />
            INTELLIGENCE
          </div>
        </div>

        <div className="hero-masthead">
          <div className="hero-the">THE</div>
          <div className="hero-udas">UDAS</div>
        </div>

        <div className="hero-report-row">
          <div>
            <span className="hero-kicker">THE SECURITY REPORT.</span>
            <h1 className="hero-headline">
              Authentication
              <br />
              Infrastructure <em>Active.</em>
            </h1>
          </div>
          <p className="hero-tagline">
            A unified, policy-driven authentication system for applications,
            identities and cryptographic access.
          </p>
        </div>
      </section>

      <section className="metrics-strip" aria-label="Demonstration metrics">
        {DEMO_METRICS.map((m) => (
          <div className="metric-cell" key={m.code}>
            <div className="metric-head">
              <span className="metric-badge">{m.code}</span>
              <span className="metric-label">{m.label}</span>
            </div>
            <div className="metric-body">
              <div className="metric-val-wrap">
                <span className="metric-value">{m.value}</span>
                <span className={`metric-delta ${m.deltaTone === "neutral" ? "neutral" : ""}`}>
                  {m.delta}
                </span>
              </div>
              <SparklineBars bars={m.bars} />
            </div>
          </div>
        ))}
      </section>

      <section className="center-lower">
        <div className="lower-panel">
          <div className="section-heading-row">
            <h2 className="section-display-title">CREDENTIAL LIFECYCLE.</h2>
          </div>
          <LifecycleDonut />
        </div>

        <div className="lower-panel">
          <div className="section-heading-row">
            <h2 className="section-display-title">SYSTEM TOPOLOGY.</h2>
            <span className="section-fig">FIG. B — UDAS ARCHITECTURE (M1.5)</span>
          </div>
          <SystemTopology pgStatus={pgStatus} />
        </div>
      </section>

      <div className="bottom-globe-cap">
        <WorldMapGlobe variant="bottom" />
      </div>
    </>
  );
}
