/**
 * The security profile's shield: a solid shield in the level's color with one to four notches, so the
 * level reads without color too. Custom is gray with a slider mark. At small sizes (the footer) four
 * notches blur, so it shows three slots: Relaxed none, Balanced one, Careful two, Paranoid three.
 */
const PATH = "M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z";
const NOTCHES: Record<string, number> = { relaxed: 1, balanced: 2, careful: 3, paranoid: 4 };

export default function Shield({ level, size = 24, title }: { level: string | null; size?: number; title?: string }) {
  const n = level ? NOTCHES[level] ?? 0 : 0;
  const custom = n === 0;
  const small = size < 20;
  const on = (i: number) => (n >= i ? 1 : 0.28);
  const onSmall = (i: number) => (n - 1 >= i ? 1 : 0.3);
  return (
    <svg className={`shield shield-${custom ? "custom" : level}`} width={size} height={size} viewBox="0 0 24 24"
      role={title ? "img" : undefined} aria-label={title} aria-hidden={title ? undefined : true}>
      <path d={PATH} className="shield-body" />
      {custom ? (
        <g className="shield-mark">
          <path d="M8.5 9.5h7M8.5 14.5h7" strokeWidth={1.3} strokeLinecap="round" fill="none" />
          <circle cx={10.5} cy={9.5} r={1.4} />
          <circle cx={13.5} cy={14.5} r={1.4} />
        </g>
      ) : small ? (
        <g className="shield-notch">
          <rect x={8} y={15.5} width={8} height={2.2} rx={1} fillOpacity={onSmall(1)} />
          <rect x={8} y={11.8} width={8} height={2.2} rx={1} fillOpacity={onSmall(2)} />
          <rect x={8} y={8.1} width={8} height={2.2} rx={1} fillOpacity={onSmall(3)} />
        </g>
      ) : (
        <g className="shield-notch">
          <rect x={8.5} y={16} width={7} height={1.5} rx={0.75} fillOpacity={on(1)} />
          <rect x={8.5} y={13.2} width={7} height={1.5} rx={0.75} fillOpacity={on(2)} />
          <rect x={8.5} y={10.4} width={7} height={1.5} rx={0.75} fillOpacity={on(3)} />
          <rect x={8.5} y={7.6} width={7} height={1.5} rx={0.75} fillOpacity={on(4)} />
        </g>
      )}
    </svg>
  );
}
