// The picture on an empty vault: a stack of blank cards on a patch of the lock screen's lattice,
// the front one with a key, and two small sparkles. Drawn in the theme's colors
// (CSS variables), so it fits every theme in light and dark. Decorative: hidden from screen readers.
/** `glyph`: what the front card shows, a key (an empty vault) or a folder (no folders yet). */
export default function EmptyVaultArt({ glyph = "key" }: { glyph?: "key" | "folder" }) {
  return (
    <svg className="empty-art" viewBox="0 0 220 160" width="220" height="160" aria-hidden="true" focusable="false">
      <defs>
        {/* The lattice: lines 22 apart at ±60°, like the lock screen's. */}
        <pattern id="empty-l1" width="22" height="22" patternUnits="userSpaceOnUse" patternTransform="rotate(60)">
          <path d="M0 0.5 H22" stroke="var(--text)" strokeOpacity="0.1" strokeWidth="1" />
        </pattern>
        <pattern id="empty-l2" width="22" height="22" patternUnits="userSpaceOnUse" patternTransform="rotate(-60)">
          <path d="M0 0.5 H22" stroke="var(--text)" strokeOpacity="0.1" strokeWidth="1" />
        </pattern>
        <radialGradient id="empty-fade">
          <stop offset="0.45" stopColor="#fff" />
          <stop offset="1" stopColor="#fff" stopOpacity="0" />
        </radialGradient>
        <mask id="empty-mask"><ellipse cx="110" cy="84" rx="104" ry="74" fill="url(#empty-fade)" /></mask>
        <radialGradient id="empty-glow">
          <stop offset="0" stopColor="var(--accent)" stopOpacity="0.22" />
          <stop offset="1" stopColor="var(--accent)" stopOpacity="0" />
        </radialGradient>
      </defs>

      <g mask="url(#empty-mask)">
        <rect width="220" height="160" fill="url(#empty-l1)" />
        <rect width="220" height="160" fill="url(#empty-l2)" />
      </g>
      <ellipse cx="110" cy="92" rx="70" ry="46" fill="url(#empty-glow)" />

      <g className="empty-art-cards">
        {/* The two blank cards behind */}
        <rect x="58" y="34" width="104" height="66" rx="10" fill="var(--surface)" stroke="var(--border)" transform="rotate(-8 110 67)" opacity="0.7" />
        <rect x="58" y="38" width="104" height="66" rx="10" fill="var(--surface)" stroke="var(--border)" transform="rotate(5 110 71)" opacity="0.85" />
        {/* The front card: a key and two lines of placeholder text */}
        <rect x="56" y="46" width="108" height="70" rx="10" fill="var(--surface)" stroke="var(--border)" />
        <rect x="68" y="60" width="26" height="26" rx="7" fill="var(--accent)" fillOpacity="0.14" />
        <g stroke="var(--accent)" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" fill="none">
          {glyph === "folder"
            ? <path d="M73 67.5 H78 L80.5 70 H87 Q88.5 70 88.5 71.5 V78.5 Q88.5 80 87 80 H73 Q71.5 80 71.5 78.5 V69 Q71.5 67.5 73 67.5 Z" />
            : <>
              <circle cx="77" cy="73" r="4.5" />
              <path d="M81 73 H89 M86 73 V77 M89 73 V76" />
            </>}
        </g>
        <rect x="102" y="63" width="48" height="6" rx="3" fill="var(--text)" fillOpacity="0.16" />
        <rect x="102" y="76" width="32" height="6" rx="3" fill="var(--text)" fillOpacity="0.09" />
        <rect x="68" y="96" width="82" height="6" rx="3" fill="var(--text)" fillOpacity="0.07" />
      </g>

      {/* Two small sparkles by the corner: decoration only, nothing that reads as a button. */}
      <g className="empty-art-plus" fill="var(--accent)">
        <path d="M162 34 Q163.5 44.5 174 46 Q163.5 47.5 162 58 Q160.5 47.5 150 46 Q160.5 44.5 162 34 Z" />
        <path d="M178 58 Q178.7 63.3 184 64 Q178.7 64.7 178 70 Q177.3 64.7 172 64 Q177.3 63.3 178 58 Z" opacity="0.55" />
      </g>
    </svg>
  );
}
