/**
 * Exploded isometric bearer credential anatomy illustration (FIG. A).
 * Depicts structural layers only — never real bearer secrets.
 */
export function CredentialAnatomy() {
  return (
    <div className="anatomy-box">
      <svg viewBox="0 0 190 155" style={{ width: "100%", maxWidth: 185, display: "block" }} aria-label="Exploded bearer credential anatomy diagram">
        {/* Layer 04: TTL */}
        <g transform="translate(0, 44)">
          <polygon points="18,68 78,44 134,70 74,94" fill="#e5dfd1" stroke="#141414" strokeWidth="1.4" />
          <polygon points="18,68 74,94 74,100 18,74" fill="#c9c1af" stroke="#141414" strokeWidth="1.2" />
          <polygon points="74,94 134,70 134,76 74,100" fill="#b4ab97" stroke="#141414" strokeWidth="1.2" />
          <line x1="126" y1="68" x2="152" y2="68" stroke="#141414" strokeWidth="0.9" />
          <text x="155" y="71" fontFamily="IBM Plex Mono, monospace" fontSize="8" fontWeight="600" fill="#d31d21">04</text>
          <text x="167" y="71" fontFamily="IBM Plex Mono, monospace" fontSize="8" fontWeight="600" fill="#141414">TTL</text>
        </g>

        {/* Layer 03: SCOPE */}
        <g transform="translate(0, 22)">
          <polygon points="18,62 78,38 134,64 74,88" fill="#f8f4ea" stroke="#141414" strokeWidth="1.4" />
          <polygon points="18,62 74,88 74,93 18,67" fill="#dfd7c6" stroke="#141414" strokeWidth="1.1" />
          <polygon points="74,88 134,64 134,69 74,93" fill="#c9c0ad" stroke="#141414" strokeWidth="1.1" />
          <circle cx="64" cy="64" r="6" fill="#e8b730" stroke="#141414" strokeWidth="1" />
          <path d="M70 64 L92 56 L96 60 L90 62" fill="none" stroke="#141414" strokeWidth="1.3" />
          <line x1="126" y1="62" x2="147" y2="62" stroke="#141414" strokeWidth="0.9" />
          <text x="150" y="65" fontFamily="IBM Plex Mono, monospace" fontSize="8" fontWeight="600" fill="#d31d21">03</text>
          <text x="162" y="65" fontFamily="IBM Plex Mono, monospace" fontSize="8" fontWeight="600" fill="#141414">SCOPE</text>
        </g>

        {/* Layer 02: MAC */}
        <g transform="translate(0, 0)">
          <polygon points="18,56 78,32 134,58 74,82" fill="#d31d21" stroke="#141414" strokeWidth="1.4" />
          <polygon points="18,56 74,82 74,87 18,61" fill="#a81519" stroke="#141414" strokeWidth="1.1" />
          <polygon points="74,82 134,58 134,63 74,87" fill="#8e1014" stroke="#141414" strokeWidth="1.1" />
          <rect x="64" y="48" width="18" height="14" rx="2" fill="#ff968d" stroke="#141414" strokeWidth="0.9" transform="rotate(-22 73 55)" />
          <line x1="126" y1="54" x2="147" y2="54" stroke="#141414" strokeWidth="0.9" />
          <text x="150" y="57" fontFamily="IBM Plex Mono, monospace" fontSize="8" fontWeight="600" fill="#d31d21">02</text>
          <text x="162" y="57" fontFamily="IBM Plex Mono, monospace" fontSize="8" fontWeight="600" fill="#141414">MAC</text>
        </g>

        {/* Layer 01: ID */}
        <g transform="translate(0, -24)">
          <polygon points="18,52 78,28 134,54 74,78" fill="#fdfaf2" stroke="#141414" strokeWidth="1.5" />
          <polygon points="18,52 74,78 74,82 18,56" fill="#dfd7c6" stroke="#141414" strokeWidth="1.1" />
          <polygon points="74,78 134,54 134,58 74,82" fill="#ccc2ae" stroke="#141414" strokeWidth="1.1" />
          <text x="48" y="48" fontFamily="Anton, Impact, sans-serif" fontSize="10" fill="#141414" transform="rotate(-21 48 48)">UDAS</text>
          <text x="54" y="61" fontFamily="IBM Plex Mono, monospace" fontSize="7" fill="#5a554c" transform="rotate(-21 54 61)">udas_b1_...</text>
          <line x1="128" y1="52" x2="152" y2="52" stroke="#141414" strokeWidth="0.9" />
          <text x="155" y="55" fontFamily="IBM Plex Mono, monospace" fontSize="8" fontWeight="600" fill="#d31d21">01</text>
          <text x="167" y="55" fontFamily="IBM Plex Mono, monospace" fontSize="8" fontWeight="600" fill="#141414">ID</text>
        </g>
      </svg>
      <div className="anatomy-caption">
        FIG. A — CREDENTIAL ANATOMY
        <br />
        (BEARER TOKEN, M1)
      </div>
    </div>
  );
}
