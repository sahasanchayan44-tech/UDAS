export function SparklineBars({ bars }: { bars: number[] }) {
  return (
    <svg viewBox="0 0 60 32" style={{ width: 58, height: 30, flexShrink: 0 }} aria-hidden="true">
      {bars.map((h, idx) => {
        const bh = Math.max(3, Math.round((h / 100) * 28));
        return (
          <rect
            key={idx}
            x={idx * 6}
            y={30 - bh}
            width="4"
            height={bh}
            fill={idx >= bars.length - 2 ? "#d31d21" : "#c75b57"}
          />
        );
      })}
    </svg>
  );
}

export function RiskSparkline() {
  return (
    <svg viewBox="0 0 120 48" style={{ width: 120, height: 46, flexShrink: 0 }} aria-hidden="true">
      <line x1="0" y1="42" x2="120" y2="42" stroke="#141414" strokeWidth="1" />
      <polyline
        points="4,36 20,30 34,33 50,20 66,24 84,12 100,15 116,6"
        fill="none"
        stroke="#141414"
        strokeWidth="2"
      />
      {[
        [4, 36],
        [34, 33],
        [50, 20],
        [84, 12],
        [116, 6],
      ].map(([cx, cy], i) => (
        <circle key={i} cx={cx} cy={cy} r="2.5" fill={i === 4 ? "#d31d21" : "#141414"} />
      ))}
    </svg>
  );
}
