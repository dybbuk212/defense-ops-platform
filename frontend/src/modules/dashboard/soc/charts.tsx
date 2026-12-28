/**
 * Graphiques du tableau de bord SOC (maquette LogRhythm) : tendances SVG,
 * donuts avec étiquettes extérieures dépliées, barres horizontales avec
 * valeur en bout de barre. Ces composants n'inventent aucune donnée —
 * ils affichent exactement ce que l'agrégation leur passe ; les états
 * vides sont signalés par EmptyState plutôt que masqués.
 */
export interface Slice {
  label: string;
  value: number;
  color: string;
}

export interface BarRow {
  label: string;
  value: number;
  display: string;
}

export interface ChartSeries {
  label: string;
  color: string;
  values: number[];
}

export function EmptyState({ text }: { text: string }) {
  return (
    <div className="mt-2 flex min-h-32 items-center justify-center rounded border border-dashed border-night-600 p-4 text-center text-xs text-steel-500">
      {text}
    </div>
  );
}

export function LineChart({
  series,
  labels,
  logScale = false,
}: {
  series: ChartSeries[];
  labels: string[];
  logScale?: boolean;
}) {
  const W = 640;
  const H = 206;
  const padL = 38;
  const padR = 10;
  const padT = 10;
  const padB = 26;
  const iw = W - padL - padR;
  const ih = H - padT - padB;
  const n = labels.length;
  const maxV = series.reduce((m, s) => s.values.reduce((mm, v) => Math.max(mm, v), m), 0);
  const useLog = logScale && maxV >= 100;
  const yOf = (v: number): number => {
    if (useLog) {
      const hi = Math.log10(Math.max(1000, maxV));
      return padT + ih - ((Math.log10(Math.max(1, v)) - 1) / (hi - 1)) * ih;
    }
    return padT + ih - (v / Math.max(1, maxV)) * ih;
  };
  const ticks: Array<{ y: number; label: string }> = useLog
    ? [
        { v: 1000, label: '1.0k' },
        { v: 100, label: '100' },
        { v: 10, label: '10' },
      ].map((t) => ({ y: yOf(t.v), label: t.label }))
    : [0, 0.25, 0.5, 0.75, 1].map((f) => ({ y: yOf(maxV * f), label: String(Math.round(maxV * f)) }));
  const xOf = (i: number) => padL + iw * (n <= 1 ? 0.5 : i / (n - 1));
  const step = Math.max(1, Math.ceil(n / 6));
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="mt-1 w-full" role="img" aria-label="graphique de tendance">
      {ticks.map((t, i) => (
        <g key={i}>
          <line x1={padL} x2={W - padR} y1={t.y} y2={t.y} stroke="#232a35" strokeWidth="1" />
          <text x={padL - 5} y={t.y + 3} textAnchor="end" fontSize="9" fill="#7d8aa0">
            {t.label}
          </text>
        </g>
      ))}
      {labels.map((l, i) =>
        i % step === 0 || i === n - 1 ? (
          <text key={i} x={i === n - 1 ? xOf(i) - 14 : xOf(i)} y={H - 8} textAnchor="middle" fontSize="9" fill="#7d8aa0">
            {l}
          </text>
        ) : null,
      )}
      {series.map((s, si) => (
        <g key={si}>
          <polyline
            fill="none"
            stroke={s.color}
            strokeWidth={si === 0 ? 1.8 : 1.3}
            points={s.values.map((v, i) => `${xOf(i).toFixed(1)},${yOf(v).toFixed(1)}`).join(' ')}
          />
          {s.values.map((v, i) =>
            v > 0 ? (
              <circle key={i} cx={xOf(i)} cy={yOf(v)} r="2.2" fill={s.color}>
                <title>{`${s.label} — ${labels[i]} : ${v}`}</title>
              </circle>
            ) : null,
          )}
        </g>
      ))}
    </svg>
  );
}

export function DonutChart({ slices, height = 280, compact = false }: { slices: Slice[]; height?: number; compact?: boolean }) {
  const W = compact ? 380 : 640;
  const H = height;
  const cx = W / 2;
  const cy = height / 2 - 4;
  const rOut = compact ? 82 : 98;
  const rIn = compact ? 54 : 62;
  const total = slices.reduce((s, x) => s + x.value, 0);
  if (total <= 0) return <EmptyState text="Aucune donnée à répartir." />;
  const C = 2 * Math.PI * ((rOut + rIn) / 2);
  interface Item {
    s: Slice;
    ex: number;
    ey: number;
    lx: number;
    ly: number;
    left: boolean;
    len: number;
    off: number;
  }
  let acc = 0;
  const items: Item[] = slices.map((s) => {
    const frac = s.value / total;
    const a0 = -Math.PI / 2 + (acc / total) * 2 * Math.PI;
    const am = a0 + frac * Math.PI;
    const item: Item = {
      s,
      ex: cx + Math.cos(am) * rOut,
      ey: cy + Math.sin(am) * rOut,
      lx: cx + Math.cos(am) * (rOut + 36),
      ly: cy + Math.sin(am) * (rOut + 32),
      left: Math.cos(am) < 0,
      len: frac * C,
      off: -(acc / total) * C,
    };
    acc += s.value;
    return item;
  });
  // Dépliage vertical des étiquettes par côté (espacement minimal de 14 px),
  // comme les labels à lignes de rappel de la maquette.
  [true, false].forEach((isLeft) => {
    const g = items.filter((it) => it.left === isLeft).sort((a, b) => a.ly - b.ly);
    if (!g.length) return;
    let prev = -1e9;
    g.forEach((it) => {
      it.ly = Math.max(it.ly, prev + 14);
      prev = it.ly;
    });
    const over = g[g.length - 1].ly - (H - 10);
    if (over > 0) g.forEach((it) => {
      it.ly -= over;
    });
    if (g[0].ly < 10) {
      const sh = 10 - g[0].ly;
      g.forEach((it) => {
        it.ly += sh;
      });
    }
  });
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="mt-1 w-full" role="img" aria-label="graphique en anneau">
      {items.map((it, i) => (
        <circle
          key={i}
          cx={cx}
          cy={cy}
          r={(rOut + rIn) / 2}
          fill="none"
          stroke={it.s.color}
          strokeWidth={rOut - rIn}
          strokeDasharray={`${Math.max(0, it.len - 1.5)} ${C - it.len + 1.5}`}
          strokeDashoffset={it.off}
          transform={`rotate(-90 ${cx} ${cy})`}
        >
          <title>{`${it.s.label} : ${it.s.value}`}</title>
        </circle>
      ))}
      {items.map((it, i) => {
        const tx = it.left ? it.lx - 6 : it.lx + 6;
        return (
          <g key={i}>
            <polyline
              points={`${it.ex},${it.ey} ${it.lx},${it.ly} ${tx},${it.ly}`}
              fill="none"
              stroke="#4b5a6e"
              strokeWidth="1"
            />
            <text x={tx} y={it.ly + 3} fontSize={compact ? 12 : 11} fill="#aebccf" textAnchor={it.left ? 'end' : 'start'}>
              {it.s.label}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

export function BarList({ rows, tone = 'blue' }: { rows: BarRow[]; tone?: 'blue' | 'amber' }) {
  if (!rows.length) return <EmptyState text="Aucune donnée." />;
  const max = Math.max(1, ...rows.map((r) => r.value));
  const bg = tone === 'amber' ? 'linear-gradient(90deg,#7d5207,#f0ad2c)' : 'linear-gradient(90deg,#16456c,#2f83c9)';
  return (
    <div className="mt-2 space-y-[7px]" role="table" aria-label="barres horizontales">
      {rows.map((r) => {
        const pct = Math.max(1.5, (r.value / max) * 100);
        const outside = pct < 14;
        return (
          <div key={r.label} className="flex items-center gap-2 text-[11px]">
            <div className="w-[46%] truncate text-steel-300" title={r.label}>
              {r.label}
            </div>
            <div className="h-3.5 flex-1">
              <div
                className="flex h-full items-center justify-end pr-1 text-[9px] font-bold text-white"
                style={{ width: `${pct}%`, background: bg }}
              >
                {outside ? '' : r.display}
              </div>
            </div>
            {outside && <span className="text-[9px] font-bold text-steel-300">{r.display}</span>}
          </div>
        );
      })}
    </div>
  );
}
