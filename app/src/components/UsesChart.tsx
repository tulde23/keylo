import { useMemo, useState } from "react";

/**
 * Uses over time, as a sparkline: one series (uses per day, or per hour for the last 24 hours), so
 * no legend — the title names it. A 2px line over a faint area; the peak and the latest value are
 * marked and labeled; hovering (or arrowing through it) shows a crosshair and that period's count.
 */
export default function UsesChart({ times, days, title }: {
  /** When each use happened (ms since the epoch). */
  times: number[];
  /** How far back: 1 = the last 24 hours, by hour; otherwise that many days, by day. */
  days: number;
  title?: string;
}) {
  const hourly = days <= 1;
  const bins = useMemo(() => {
    const n = hourly ? 24 : days;
    const end = new Date();
    if (hourly) end.setMinutes(0, 0, 0); else end.setHours(0, 0, 0, 0);
    const out = Array.from({ length: n }, (_, i) => {
      const d = new Date(end);
      // Day bins step by calendar day, so a DST change doesn't shift them.
      if (hourly) d.setHours(d.getHours() - (n - 1 - i)); else d.setDate(d.getDate() - (n - 1 - i));
      return { start: d, n: 0 };
    });
    const index = new Map(out.map((b, i) => [b.start.getTime(), i]));
    for (const t of times) {
      const d = new Date(t);
      if (hourly) d.setMinutes(0, 0, 0); else d.setHours(0, 0, 0, 0);
      const i = index.get(d.getTime());
      if (i !== undefined) out[i].n += 1;
    }
    return out;
  }, [times, days, hourly]);
  const [hover, setHover] = useState<number | null>(null);

  const total = bins.reduce((a, b) => a + b.n, 0);
  const peak = Math.max(0, ...bins.map((b) => b.n));
  const top = Math.max(1, peak) * 1.15; // headroom so the peak's label fits
  const last = bins.length - 1;
  const x = (i: number) => (i / last) * 100;
  const y = (n: number) => 100 - (n / top) * 100;
  const line = bins.map((b, i) => `${i ? "L" : "M"}${x(i).toFixed(2)},${y(b.n).toFixed(2)}`).join(" ");
  const area = `${line} L100,100 L0,100 Z`;
  const peakAt = peak > 0 ? bins.findIndex((b) => b.n === peak) : -1;

  const when = (d: Date) => hourly
    ? `${d.toLocaleDateString(undefined, { weekday: "short" })} ${d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}`
    : d.toLocaleDateString(undefined, { weekday: "short", month: "short", day: "numeric" });
  const tip = (i: number) => `${when(bins[i].start)} · ${bins[i].n} use${bins[i].n === 1 ? "" : "s"}`;
  const first = hourly ? bins[0].start.toLocaleTimeString([], { hour: "numeric" }) : bins[0].start.toLocaleDateString(undefined, { month: "short", day: "numeric" });

  const key = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowLeft") { e.preventDefault(); setHover((h) => Math.max(0, (h ?? last + 1) - 1)); }
    else if (e.key === "ArrowRight") { e.preventDefault(); setHover((h) => Math.min(last, (h ?? -1) + 1)); }
  };
  const move = (e: React.MouseEvent<HTMLDivElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    setHover(Math.round(Math.min(1, Math.max(0, (e.clientX - r.left) / r.width)) * last));
  };

  return (
    <figure className="spark" aria-label={`${title ?? "Uses"}: ${total} in total, at most ${peak} in one ${hourly ? "hour" : "day"}`}>
      {title && <figcaption className="spark-title"><span>{title}</span><span className="muted small-text">{total} use{total === 1 ? "" : "s"}</span></figcaption>}
      <div className="spark-plot" tabIndex={0} onMouseMove={move} onMouseLeave={() => setHover(null)} onKeyDown={key} onBlur={() => setHover(null)}
        role="img" aria-label={hover !== null ? tip(hover) : undefined}>
        <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
          <path d={area} className="spark-area" />
          <path d={line} className="spark-line" vectorEffect="non-scaling-stroke" />
        </svg>
        {peakAt >= 0 && peakAt !== last && (
          <Marker x={x(peakAt)} y={y(peak)} label={`${peak}`} title={`Peak: ${tip(peakAt)}`} />
        )}
        <Marker x={100} y={y(bins[last].n)} label={`${bins[last].n}`} title={tip(last)} strong />
        {hover !== null && (
          <>
            <span className="spark-cross" style={{ left: `${x(hover)}%` }} />
            <span className="spark-dot hover" style={{ left: `${x(hover)}%`, top: `${y(bins[hover].n)}%` }} />
            <span className={`spark-tip${hover < last / 4 ? " start" : hover > (last * 3) / 4 ? " end" : ""}`} style={{ left: `${x(hover)}%` }}>{tip(hover)}</span>
          </>
        )}
        {total === 0 && <div className="spark-empty muted small-text">No uses in this period</div>}
      </div>
      <div className="spark-x muted"><span>{first}</span><span>{hourly ? "Now" : "Today"}</span></div>
    </figure>
  );
}

function Marker({ x, y, label, title, strong }: { x: number; y: number; label: string; title: string; strong?: boolean }) {
  return (
    <>
      <span className={`spark-dot${strong ? " strong" : ""}`} style={{ left: `${x}%`, top: `${y}%` }} title={title} />
      <span className={`spark-label${x > 92 ? " end" : ""}`} style={{ left: `${x}%`, top: `${y}%` }}>{label}</span>
    </>
  );
}
