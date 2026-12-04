import { useMemo } from "react";

/**
 * Uses over time, as a column chart: one series (uses per day, or per hour for the last 24 hours),
 * so no legend — the title names it. A labeled y-axis with light gridlines, date labels at a readable
 * interval, the peak labeled with its value, and every bar names its period and count on hover/focus.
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
    const step = hourly ? 3_600_000 : 86_400_000;
    const end = new Date();
    if (hourly) end.setMinutes(0, 0, 0); else end.setHours(0, 0, 0, 0);
    const first = end.getTime() - (n - 1) * step;
    const out = Array.from({ length: n }, (_, i) => {
      // Day bins step by calendar day, so a DST change doesn't shift them.
      const d = new Date(first);
      if (hourly) d.setTime(first + i * step); else d.setDate(d.getDate() + i);
      return { start: d, n: 0 };
    });
    for (const t of times) {
      const d = new Date(t);
      if (hourly) d.setMinutes(0, 0, 0); else d.setHours(0, 0, 0, 0);
      const i = hourly ? Math.round((d.getTime() - first) / step) : out.findIndex((b) => b.start.getTime() === d.getTime());
      if (i >= 0 && i < n) out[i].n += 1;
    }
    return out;
  }, [times, days, hourly]);

  const total = bins.reduce((a, b) => a + b.n, 0);
  const peak = Math.max(0, ...bins.map((b) => b.n));
  const top = niceCeil(peak);
  const ticks = top <= 1 ? [0, 1] : [0, top / 2, top].filter((v) => Number.isInteger(v));
  const peakAt = bins.findIndex((b) => b.n === peak && peak > 0);

  // Label every k-th bin so labels never crowd, always ending on the latest one.
  const every = hourly ? 6 : days <= 7 ? 1 : days <= 14 ? 2 : 7;
  const label = (i: number) => {
    if ((bins.length - 1 - i) % every !== 0) return "";
    const d = bins[i].start;
    if (i === bins.length - 1) return hourly ? "Now" : "Today";
    return hourly ? d.toLocaleTimeString([], { hour: "numeric" }) : d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
  };
  const tip = (b: { start: Date; n: number }) => {
    const when = hourly
      ? `${b.start.toLocaleDateString(undefined, { weekday: "short" })} ${b.start.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}`
      : b.start.toLocaleDateString(undefined, { weekday: "short", month: "short", day: "numeric" });
    return `${when} · ${b.n} use${b.n === 1 ? "" : "s"}`;
  };

  return (
    <figure className="uses-chart" aria-label={`${title ?? "Uses"}: ${total} in total`}>
      {title && <figcaption className="uses-chart-title"><span>{title}</span><span className="muted small-text">{total} use{total === 1 ? "" : "s"}</span></figcaption>}
      <div className="uses-chart-body">
        <div className="uses-chart-y muted" aria-hidden="true">
          {ticks.slice().reverse().map((v) => <span key={v} style={{ bottom: `${(v / top) * 100}%` }}>{v}</span>)}
        </div>
        <div className="uses-chart-plot">
          {ticks.map((v) => <span key={v} className={`uses-chart-grid${v === 0 ? " base" : ""}`} style={{ bottom: `${(v / top) * 100}%` }} aria-hidden="true" />)}
          <div className="uses-chart-bars" style={{ gridTemplateColumns: `repeat(${bins.length}, minmax(0, 1fr))` }}>
            {bins.map((b, i) => (
              <div key={b.start.getTime()} className="uses-chart-col" tabIndex={0} aria-label={tip(b)}>
                {b.n > 0 && (
                  <span className="uses-chart-bar" style={{ height: `${(b.n / top) * 100}%` }}>
                    {i === peakAt && <span className="uses-chart-peak">{b.n}</span>}
                  </span>
                )}
                <span className="uses-chart-tip" role="tooltip">{tip(b)}</span>
              </div>
            ))}
          </div>
          {total === 0 && <div className="uses-chart-empty muted small-text">No uses in this period</div>}
        </div>
      </div>
      <div className="uses-chart-x muted" style={{ gridTemplateColumns: `repeat(${bins.length}, minmax(0, 1fr))` }} aria-hidden="true">
        {bins.map((b, i) => <span key={b.start.getTime()}>{label(i)}</span>)}
      </div>
    </figure>
  );
}

/** The smallest of 1, 2, 5 × 10ⁿ at or above `v` (at least 1), for a y-axis top. */
function niceCeil(v: number) {
  if (v <= 1) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 5]) if (m * p >= v) return m * p;
  return 10 * p;
}
