import { DEMO_LIFECYCLE } from "../data/demoData";

export function LifecycleDonut() {
  const r = 56;
  const c = 2 * Math.PI * r;
  let offset = 0;

  return (
    <div className="lifecycle-wrap">
      <svg viewBox="0 0 150 150" style={{ width: 146, height: 146 }} role="img" aria-label="Demo credential lifecycle distribution">
        <circle cx="75" cy="75" r={r} fill="none" stroke="#141414" strokeWidth="26" />
        {DEMO_LIFECYCLE.map((seg) => {
          const len = (seg.pct / 100) * c;
          const el = (
            <circle
              key={seg.label}
              cx="75"
              cy="75"
              r={r}
              fill="none"
              stroke={seg.color}
              strokeWidth="22"
              strokeDasharray={`${len} ${c - len}`}
              strokeDashoffset={-offset}
              transform="rotate(-90 75 75)"
            />
          );
          offset += len;
          return el;
        })}
        <circle cx="75" cy="75" r="44" fill="#f3ede0" stroke="#141414" strokeWidth="1.4" />
        <text x="75" y="72" textAnchor="middle" fontFamily="Anton, Impact, sans-serif" fontSize="22" fill="#141414">
          48,392
        </text>
        <text x="75" y="88" textAnchor="middle" fontFamily="IBM Plex Mono, monospace" fontSize="8.5" letterSpacing="1" fill="#5a554c">
          DEMO TOTAL
        </text>
      </svg>

      <ul className="lifecycle-legend">
        {DEMO_LIFECYCLE.map((seg) => (
          <li key={seg.label}>
            <span className="legend-swatch" style={{ backgroundColor: seg.color }} />
            <span>{seg.label}</span>
            <span className="legend-pct">{seg.pct.toFixed(1)}%</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
