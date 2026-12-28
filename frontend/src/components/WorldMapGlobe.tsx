/**
 * Signature hemispherical beating world map (SVG).
 * Activity nodes & arcs are clearly labelled DEMONSTRATION visuals only —
 * they do NOT represent real users or live authentication locations.
 */
export function WorldMapGlobe({ variant = "top" }: { variant?: "top" | "bottom" }) {
  if (variant === "bottom") {
    return (
      <svg
        viewBox="0 0 600 90"
        preserveAspectRatio="xMidYMin slice"
        style={{ width: "100%", height: "100%", display: "block" }}
        aria-hidden="true"
      >
        <defs>
          <radialGradient id="bottomGlobeGrad" cx="50%" cy="120%" r="85%">
            <stop offset="0%" stopColor="#e34234" />
            <stop offset="65%" stopColor="#c4191e" />
            <stop offset="100%" stopColor="#8d0e13" />
          </radialGradient>
        </defs>
        <ellipse cx="300" cy="180" rx="285" ry="170" fill="url(#bottomGlobeGrad)" stroke="#141414" strokeWidth="1.5" />
        <ellipse cx="300" cy="180" rx="220" ry="152" fill="none" stroke="#141414" strokeWidth="0.7" opacity="0.55" />
        <ellipse cx="300" cy="180" rx="145" ry="140" fill="none" stroke="#141414" strokeWidth="0.7" opacity="0.55" />
        <ellipse cx="300" cy="180" rx="68" ry="135" fill="none" stroke="#141414" strokeWidth="0.7" opacity="0.55" />
        <line x1="20" y1="36" x2="580" y2="36" stroke="#141414" strokeWidth="0.6" opacity="0.45" />
        <line x1="5" y1="62" x2="595" y2="62" stroke="#141414" strokeWidth="0.6" opacity="0.45" />
      </svg>
    );
  }

  const nodes = [
    { id: "us", x: 145, y: 118, hub: false },
    { id: "br", x: 205, y: 196, hub: false },
    { id: "eu", x: 312, y: 92, hub: false },
    { id: "af", x: 332, y: 158, hub: false },
    { id: "in", x: 432, y: 144, hub: true },
    { id: "sg", x: 468, y: 175, hub: false },
    { id: "jp", x: 515, y: 108, hub: false },
    { id: "au", x: 510, y: 215, hub: false },
  ];

  const arcs = [
    "M 145 118 Q 225 56 312 92",
    "M 312 92 Q 374 70 432 144",
    "M 145 118 Q 288 30 432 144",
    "M 205 196 Q 272 130 332 158",
    "M 332 158 Q 382 118 432 144",
    "M 432 144 Q 475 96 515 108",
    "M 432 144 Q 454 166 468 175",
    "M 432 144 Q 485 165 510 215",
  ];

  return (
    <svg
      viewBox="0 0 640 310"
      className="world-map-svg"
      style={{ width: "100%", height: "100%", display: "block" }}
      role="img"
      aria-label="Illustration of global authentication topology with demonstration activity nodes"
    >
      <defs>
        <clipPath id="globeClip">
          <ellipse cx="340" cy="40" rx="286" ry="262" />
        </clipPath>
        <radialGradient id="crimsonGlobe" cx="62%" cy="46%" r="65%">
          <stop offset="0%" stopColor="#ff5f4f" />
          <stop offset="28%" stopColor="#d92226" />
          <stop offset="72%" stopColor="#b01419" />
          <stop offset="100%" stopColor="#7a0b0f" />
        </radialGradient>
        <radialGradient id="hubGlow" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="1" />
          <stop offset="35%" stopColor="#ff9b8f" stopOpacity="0.85" />
          <stop offset="100%" stopColor="#d31d21" stopOpacity="0" />
        </radialGradient>
      </defs>

      {/* Main globe body */}
      <ellipse cx="340" cy="40" rx="286" ry="262" fill="url(#crimsonGlobe)" stroke="#141414" strokeWidth="1.6" />

      <g clipPath="url(#globeClip)">
        {/* Graticule longitude curves */}
        {[240, 175, 110, 45].map((rx) => (
          <ellipse key={rx} cx="340" cy="40" rx={rx} ry="262" fill="none" stroke="#141414" strokeWidth="0.65" opacity="0.45" />
        ))}
        {/* Graticule latitude lines */}
        {[70, 112, 155, 198, 240, 275].map((y) => (
          <path key={y} d={`M 45 ${y} Q 340 ${y + 24} 635 ${y}`} fill="none" stroke="#141414" strokeWidth="0.65" opacity="0.42" />
        ))}

        {/* Simplified recognizable world landmasses */}
        <g fill="#191616" stroke="#141414" strokeWidth="0.7">
          {/* North America */}
          <path d="M 96 62 L 138 48 L 194 52 L 222 72 L 208 92 L 185 104 L 176 126 L 154 140 L 142 156 L 130 148 L 116 124 L 94 106 L 82 84 Z" />
          {/* Greenland */}
          <path d="M 228 24 L 266 20 L 274 42 L 248 56 L 226 42 Z" />
          {/* South America */}
          <path d="M 168 162 L 204 166 L 230 192 L 224 226 L 204 260 L 188 268 L 180 232 L 166 198 Z" />
          {/* Europe */}
          <path d="M 284 72 L 320 56 L 352 62 L 358 84 L 334 98 L 312 104 L 290 100 L 278 88 Z" />
          {/* UK */}
          <path d="M 276 74 L 284 70 L 286 84 L 278 86 Z" />
          {/* Africa */}
          <path d="M 286 118 L 328 112 L 364 128 L 376 154 L 362 192 L 342 232 L 322 230 L 312 196 L 296 168 L 280 142 Z" />
          {/* Asia */}
          <path d="M 358 56 L 424 44 L 502 52 L 548 76 L 540 106 L 512 118 L 492 142 L 474 162 L 448 156 L 434 172 L 418 158 L 404 140 L 372 132 L 358 106 Z" />
          {/* Japan */}
          <path d="M 526 96 L 538 102 L 534 118 L 522 114 Z" />
          {/* Indonesia / Maritime SE Asia */}
          <path d="M 456 176 L 484 180 L 498 188 L 468 188 Z" />
          {/* Australia */}
          <path d="M 484 202 L 528 198 L 548 220 L 538 248 L 502 246 L 482 224 Z" />
        </g>

        {/* Animated geodesic connection arcs */}
        {arcs.map((d, i) => (
          <path
            key={i}
            d={d}
            fill="none"
            stroke="#fff7f5"
            strokeWidth={i === 2 || i === 1 ? "1.35" : "0.95"}
            strokeDasharray="4 4"
            opacity="0.88"
            className="arc-flow"
          />
        ))}

        {/* Expanding concentric heartbeat rings at primary hub */}
        <circle cx="432" cy="144" r="38" fill="url(#hubGlow)" opacity="0.7" />
        <circle cx="432" cy="144" r="18" fill="none" stroke="#fff" strokeWidth="1.2" className="pulse-ring" />
        <circle cx="432" cy="144" r="18" fill="none" stroke="#fff" strokeWidth="0.9" className="pulse-ring pulse-ring-delay" />
        <circle cx="432" cy="144" r="30" fill="none" stroke="#ffdeda" strokeWidth="0.7" opacity="0.7" />

        {/* Activity nodes */}
        {nodes.map((n) => (
          <g key={n.id}>
            <circle cx={n.x} cy={n.y} r={n.hub ? 10 : 5.5} fill="#ff8f85" opacity="0.45" />
            <circle cx={n.x} cy={n.y} r={n.hub ? 5 : 2.8} fill="#ffffff" stroke="#141414" strokeWidth="0.6" />
          </g>
        ))}
      </g>
    </svg>
  );
}
