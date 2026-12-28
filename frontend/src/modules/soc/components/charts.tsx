import React, { useEffect, useRef, useState } from "react";
import { Datum, FilterChip, MultiSeries, WORLD_LANDMASSES, fmtK } from "../data/socData";

export function useMeasure<T extends HTMLElement>(initial = 560) {
  const ref = useRef<T | null>(null);
  const [w, setW] = useState(initial);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const update = () => {
      const cw = el.clientWidth;
      if (cw > 20) setW(cw);
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, w] as const;
}

export function isFilteredMatch(itemFilterField: string | undefined, value: string, filters: FilterChip[]) {
  if (filters.length === 0) return true;
  const relevant = filters.filter((f) => f.field === itemFilterField || (itemFilterField === "tactic" && f.field === "tactic"));
  if (relevant.length === 0) return true;
  return relevant.some((f) => f.value === value);
}

export function itemMatchesAnyFilter(item: Record<string, string | undefined>, filters: FilterChip[]) {
  if (filters.length === 0) return true;
  return filters.every((f) => {
    const v = item[f.field];
    if (v === undefined) return true;
    return v.toLowerCase().includes(f.value.toLowerCase()) || f.value.toLowerCase().includes(v.toLowerCase());
  });
}

interface TooltipState {
  x: number;
  y: number;
  title: string;
  lines: { color?: string; label: string; value?: string }[];
}

function ChartTooltip({ tip, containerWidth }: { tip: TooltipState | null; containerWidth: number }) {
  if (!tip) return null;
  const estW = 210;
  const left = tip.x + 14 + estW > containerWidth ? Math.max(4, tip.x - estW - 10) : tip.x + 14;
  return (
    <div
      className="pointer-events-none absolute z-50 rounded-[2px] border border-[#3a4554] bg-[#0d1117]/95 px-2.5 py-2 shadow-2xl backdrop-blur-sm"
      style={{ left, top: Math.max(4, tip.y - 10), minWidth: 160, maxWidth: 280 }}
    >
      <div className="mb-1.5 border-b border-[#28303b] pb-1 text-[11px] font-semibold text-[#e8edf3] break-words">{tip.title}</div>
      {tip.lines.map((l, i) => (
        <div key={i} className="flex items-center justify-between gap-4 py-[1px] text-[11px]">
          <span className="flex items-center gap-1.5 text-[#aeb8c4] truncate max-w-[185px]">
            {l.color && <span className="inline-block h-2 w-2 shrink-0 rounded-[1px]" style={{ background: l.color }} />}
            <span className="truncate">{l.label}</span>
          </span>
          {l.value !== undefined && <span className="font-mono font-semibold text-[#f2f5f8]">{l.value}</span>}
        </div>
      ))}
    </div>
  );
}

/* ======================================
   Donut / Pie with LogRhythm & Splunk leader lines
====================================== */
interface PieProps {
  data: Datum[];
  inner?: number; // 0 = solid pie, 0.5 = donut
  height?: number;
  leaders?: boolean;
  sideLabels?: boolean;
  labelSideCount?: number; // max items per side for spacing
  labelColor?: string;
  labelFontSize?: number;
  leaderColor?: string;
  startAngle?: number; // deg where -90 = 12 o'clock
  onSelect?: (d: Datum) => void;
  activeFilters?: FilterChip[];
  padAngle?: number;
  valueFormat?: (v: number) => string;
  footnote?: string;
  fixedSlots?: { left?: string[]; right?: string[] };
  hideLabels?: string[];
}

export const PieWithLeaders: React.FC<PieProps> = ({
  data,
  inner = 0.52,
  height = 208,
  leaders = true,
  labelColor = "#c6cfd9",
  labelFontSize = 10.5,
  leaderColor = "#5f6975",
  startAngle = -90,
  onSelect,
  activeFilters = [],
  padAngle = 0.6,
  valueFormat = fmtK,
  footnote,
  fixedSlots,
  hideLabels = [],
}) => {
  const [ref, w] = useMeasure<HTMLDivElement>(620);
  const [tip, setTip] = useState<TooltipState | null>(null);
  const svgH = footnote ? height - 16 : height;

  const charUnit = labelFontSize * 0.44;
  const maxLeftChars = leaders ? Math.max(10, Math.min(26, Math.floor((w * 0.33) / charUnit))) : 99;
  const maxRightChars = leaders ? Math.max(9, Math.min(20, Math.floor((w * 0.26) / charUnit))) : 99;
  const leftW = leaders ? Math.min(w * 0.34, maxLeftChars * charUnit) : 0;
  const rightW = leaders ? Math.min(w * 0.28, maxRightChars * charUnit) : 0;
  const leftBound = leftW + (leaders ? 10 : 0);
  const rightBound = w - rightW - (leaders ? 10 : 0);
  const r = Math.max(34, Math.min(svgH / 2 - 12, (rightBound - leftBound) / 2));
  const cx = (leftBound + rightBound) / 2;
  const cy = svgH / 2 + 2;
  const innerR = r * inner;
  const total = data.reduce((a, b) => a + Math.max(0, b.value), 0) || 1;

  const pol = (rad: number, deg: number) => {
    const a = (deg * Math.PI) / 180;
    return { x: cx + rad * Math.cos(a), y: cy + rad * Math.sin(a) };
  };

  let cursor = startAngle;
  const slices = data.map((d) => {
    const span = (Math.max(0, d.value) / total) * 360;
    const a0 = cursor + padAngle / 2;
    const a1 = cursor + span - padAngle / 2;
    cursor += span;
    const mid = (cursor - span / 2);
    const start = pol(r, a0);
    const end = pol(r, a1);
    const large = span > 180 ? 1 : 0;
    const is = pol(innerR, a1);
    const ie = pol(innerR, a0);
    const pOuter = pol(r, mid);
    const dPath =
      innerR > 0.5
        ? `M ${start.x.toFixed(2)} ${start.y.toFixed(2)} A ${r} ${r} 0 ${large} 1 ${end.x.toFixed(2)} ${end.y.toFixed(2)} L ${is.x.toFixed(2)} ${is.y.toFixed(2)} A ${innerR} ${innerR} 0 ${large} 0 ${ie.x.toFixed(2)} ${ie.y.toFixed(2)} Z`
        : `M ${cx} ${cy} L ${start.x.toFixed(2)} ${start.y.toFixed(2)} A ${r} ${r} 0 ${large} 1 ${end.x.toFixed(2)} ${end.y.toFixed(2)} Z`;
    return { d, mid, pOuter, dPath };
  });

  // Assign slots on left/right
  const visibleSlices = slices.filter((s) => !hideLabels.includes(s.d.name));
  let lefts: typeof slices = [];
  let rights: typeof slices = [];

  if (fixedSlots) {
    lefts = (fixedSlots.left || []).map((nm) => visibleSlices.find((s) => s.d.name === nm)).filter(Boolean) as typeof slices;
    rights = (fixedSlots.right || []).map((nm) => visibleSlices.find((s) => s.d.name === nm)).filter(Boolean) as typeof slices;
  } else {
    lefts = visibleSlices.filter((s) => s.pOuter.x < cx).sort((a, b) => a.pOuter.y - b.pOuter.y);
    rights = visibleSlices.filter((s) => s.pOuter.x >= cx).sort((a, b) => a.pOuter.y - b.pOuter.y);
  }

  const layoutSide = (arr: typeof slices, side: "left" | "right") => {
    const minGap = labelFontSize + 4.5;
    const topLimit = 12;
    const botLimit = svgH - 8;
    const maxFit = Math.max(1, Math.floor((botLimit - topLimit) / minGap) + 1);
    const shown = arr.length > maxFit ? arr.slice(0, maxFit) : arr;
    let slots: number[] = [];
    if (fixedSlots || shown.length <= 2) {
      if (shown.length === 1) {
        slots = [side === "right" ? botLimit - 6 : botLimit - 6];
      } else if (shown.length === 2) {
        slots = [topLimit + 4, botLimit - 2];
      } else {
        slots = shown.map((_, i) => topLimit + (i / Math.max(1, shown.length - 1)) * (botLimit - topLimit));
      }
    } else {
      const rawY = shown.map((s) => Math.min(botLimit, Math.max(topLimit, s.pOuter.y)));
      for (let i = rawY.length - 2; i >= 0; i--) rawY[i] = Math.min(rawY[i], rawY[i + 1] - minGap);
      for (let i = 0; i < rawY.length; i++) {
        const minAllowed = i === 0 ? topLimit : slots[i - 1] + minGap;
        slots.push(Math.min(Math.max(rawY[i], minAllowed), botLimit));
      }
      for (let i = 1; i < slots.length; i++) {
        if (slots[i] < slots[i - 1] + minGap) slots[i] = slots[i - 1] + minGap;
      }
    }
    const maxC = side === "left" ? maxLeftChars : maxRightChars;
    const textX = side === "left" ? leftW : w - rightW;
    const elbowX = side === "left" ? leftW + 9 : w - rightW - 9;
    return shown.map((s, i) => ({
      ...s,
      slotY: slots[i],
      elbowX,
      textX,
      side,
      label: s.d.name.length > maxC ? s.d.name.slice(0, Math.max(4, maxC - 3)) + "..." : s.d.name,
    }));
  };

  const labels = [...layoutSide(lefts, "left"), ...layoutSide(rights, "right")];

  return (
    <div ref={ref} className="relative w-full select-none" style={{ height }}>
      <svg width={w} height={height} className="overflow-visible">
        {slices.map((s, i) => {
          const match = isFilteredMatch(s.d.filterField, s.d.name, activeFilters);
          return (
            <path
              key={s.d.name + i}
              d={s.dPath}
              fill={s.d.color}
              opacity={match ? 1 : 0.2}
              className={onSelect ? "cursor-pointer transition-opacity duration-150 hover:brightness-125" : "transition-opacity"}
              onMouseEnter={(e) => {
                const rect = (e.currentTarget.ownerSVGElement as SVGSVGElement).getBoundingClientRect();
                setTip({
                  x: e.clientX - rect.left,
                  y: e.clientY - rect.top,
                  title: s.d.meta ? `${s.d.name} — ${s.d.meta}` : s.d.name,
                  lines: [
                    { color: s.d.color, label: "Value", value: valueFormat(s.d.value) + (s.d.meta === undefined && total < 1000 ? "" : "") },
                    { label: "Share", value: `${((s.d.value / total) * 100).toFixed(1)}%` },
                  ],
                });
              }}
              onMouseMove={(e) => {
                const rect = (e.currentTarget.ownerSVGElement as SVGSVGElement).getBoundingClientRect();
                setTip((t) => (t ? { ...t, x: e.clientX - rect.left, y: e.clientY - rect.top } : null));
              }}
              onMouseLeave={() => setTip(null)}
              onClick={(e) => {
                e.stopPropagation();
                onSelect?.(s.d);
              }}
            />
          );
        })}
        {leaders &&
          labels.map((l, i) => {
            const match = isFilteredMatch(l.d.filterField, l.d.name, activeFilters);
            return (
              <g
                key={"lbl" + i}
                opacity={match ? 1 : 0.3}
                className={onSelect ? "cursor-pointer" : ""}
                onClick={(e) => {
                  e.stopPropagation();
                  onSelect?.(l.d);
                }}
              >
                <polyline
                  fill="none"
                  stroke={leaderColor}
                  strokeWidth={0.85}
                  points={`${l.pOuter.x.toFixed(1)},${l.pOuter.y.toFixed(1)} ${l.elbowX},${l.slotY.toFixed(1)} ${l.side === "left" ? l.textX + 2 : l.textX - 2},${l.slotY.toFixed(1)}`}
                />
                <text
                  x={l.textX}
                  y={l.slotY + labelFontSize * 0.34}
                  textAnchor={l.side === "left" ? "end" : "start"}
                  fontSize={labelFontSize}
                  fill={labelColor}
                  style={{ fontFamily: "var(--font-sans)" }}
                >
                  {l.label}
                </text>
              </g>
            );
          })}
      </svg>
      {footnote && (
        <div className="absolute bottom-0 left-4 truncate text-[10px] italic text-[#8b95a2]" title={footnote}>
          {footnote}
        </div>
      )}
      <ChartTooltip tip={tip} containerWidth={w} />
    </div>
  );
};

/* ======================================
   Horizontal bars (LogRhythm / td)
====================================== */
interface HBarsProps {
  data: Datum[];
  height?: number; // fixed height distributes rows evenly (like LogRhythm sparse lists)
  labelWidth?: number;
  barRatio?: number;
  max?: number;
  ticks?: number[];
  formatValue?: (v: number) => string;
  formatTick?: (v: number) => string;
  labelColor?: string;
  valueInsideColor?: string;
  valueOutsideColor?: string;
  barGradient?: [string, string];
  showTicks?: boolean;
  onSelect?: (d: Datum) => void;
  activeFilters?: FilterChip[];
  maxLabelChars?: number;
}

export const HBars: React.FC<HBarsProps> = ({
  data,
  height,
  labelWidth = 136,
  barRatio = 0.66,
  max,
  ticks,
  formatValue = fmtK,
  formatTick = fmtK,
  labelColor = "#c8d1dc",
  valueInsideColor = "#ffffff",
  valueOutsideColor = "#c8d1dc",
  barGradient,
  showTicks = true,
  onSelect,
  activeFilters = [],
  maxLabelChars,
}) => {
  const gid = useRef(`g${Math.floor(Math.random() * 1e9)}`).current;
  const [ref, w] = useMeasure<HTMLDivElement>(560);
  const [tip, setTip] = useState<TooltipState | null>(null);

  const axisH = showTicks ? 22 : 4;
  const totalH = height ?? Math.max(80, data.length * 23 + axisH);
  const plotW = Math.max(40, w - labelWidth - 14);
  const maxDataVal = Math.max(...data.map((d) => d.value), 1);
  const maxTickVal = ticks && ticks.length ? Math.max(...ticks) : 0;
  const actualMax = max ?? Math.max(maxTickVal, maxDataVal * 1.06);
  const plotAreaH = totalH - axisH;
  const rowH = plotAreaH / Math.max(1, data.length);
  const barH = Math.max(5, Math.min(rowH * barRatio, 18));
  const gridTicks = ticks ?? [0, 0.25, 0.5, 0.75, 1].map((t) => actualMax * t);

  return (
    <div ref={ref} className="relative w-full select-none" style={{ height: totalH }}>
      <svg width={w} height={totalH}>
        {barGradient && (
          <defs>
            <linearGradient id={gid} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={barGradient[0]} />
              <stop offset="100%" stopColor={barGradient[1]} />
            </linearGradient>
          </defs>
        )}
        {gridTicks.map((t, i) => {
          const gx = labelWidth + (Math.min(actualMax, t) / actualMax) * plotW;
          return (
            <g key={i}>
              <line x1={gx} y1={0} x2={gx} y2={plotAreaH} stroke="#2a313b" strokeWidth={1} />
              <text
                x={gx}
                y={totalH - 6}
                textAnchor={i === 0 ? "middle" : i === gridTicks.length - 1 ? "end" : "middle"}
                fontSize={10}
                fill="#a7b1bd"
                style={{ fontFamily: "var(--font-sans)" }}
              >
                {formatTick(t)}
              </text>
            </g>
          );
        })}
        {data.map((d, i) => {
          const cy = i * rowH + rowH / 2;
          const bw = Math.max(d.value > 0 ? 2 : 0, (d.value / actualMax) * plotW);
          const match = isFilteredMatch(d.filterField, d.name, activeFilters);
          const valStr = formatValue(d.value);
          const fitsInside = bw > valStr.length * 6.6 + 12;
          const charsFit = maxLabelChars ?? Math.max(6, Math.floor((labelWidth - 8) / 5.25));
          const lbl = d.name.length > charsFit ? d.name.slice(0, Math.max(4, charsFit - 1)) + "…" : d.name;
          return (
            <g
              key={d.name + i}
              opacity={match ? 1 : 0.22}
              className={onSelect ? "cursor-pointer" : ""}
              onMouseEnter={(e) => {
                const rect = (e.currentTarget.ownerSVGElement as SVGSVGElement).getBoundingClientRect();
                setTip({
                  x: labelWidth + bw / 2,
                  y: cy - 10,
                  title: d.name,
                  lines: [{ color: d.color, label: "Count", value: formatValue(d.value) }],
                });
                void rect;
              }}
              onMouseLeave={() => setTip(null)}
              onClick={(e) => {
                e.stopPropagation();
                onSelect?.(d);
              }}
            >
              <rect x={0} y={cy - rowH / 2} width={w} height={rowH} fill="transparent" />
              <text
                x={labelWidth - 8}
                y={cy + 3.5}
                textAnchor="end"
                fontSize={10.5}
                fill={labelColor}
                style={{ fontFamily: "var(--font-sans)", letterSpacing: "-0.1px" }}
              >
                {lbl}
              </text>
              <rect
                x={labelWidth}
                y={cy - barH / 2}
                width={bw}
                height={barH}
                fill={barGradient ? `url(#${gid})` : d.color}
                className="transition-all duration-200 hover:brightness-110"
              />
              <text
                x={fitsInside ? labelWidth + bw - 6 : labelWidth + bw + 5}
                y={cy + 3.5}
                textAnchor={fitsInside ? "end" : "start"}
                fontSize={10.5}
                fontWeight={600}
                fill={fitsInside ? valueInsideColor : valueOutsideColor}
                style={{ fontFamily: "var(--font-sans)" }}
              >
                {valStr}
              </text>
            </g>
          );
        })}
      </svg>
      <ChartTooltip tip={tip} containerWidth={w} />
    </div>
  );
};

/* ======================================
   Multi-series line chart (LogRhythm)
====================================== */
interface LineChartProps {
  series: MultiSeries[];
  labels: string[];
  yTicks: number[];
  formatTick?: (v: number) => string;
  logScale?: boolean;
  minValue?: number;
  height?: number;
  xTicks?: { index: number; text: string }[];
  rightLabels?: { text: string; color: string; value: number }[];
  rightLabelWidth?: number;
  lineWidth?: number;
  endColor?: string;
  onSelectSeries?: (s: MultiSeries) => void;
  hiddenSeries?: string[];
  activeFilters?: FilterChip[];
  markersPeak?: boolean;
  maxDomain?: number;
}

export const MultiLineChart: React.FC<LineChartProps> = ({
  series,
  labels,
  yTicks,
  formatTick = (v) => (v >= 1000 ? `${(v / 1000).toFixed(1)}k` : String(v)),
  logScale = false,
  minValue,
  height = 210,
  xTicks,
  rightLabels,
  rightLabelWidth = 0,
  lineWidth = 1.7,
  endColor,
  onSelectSeries,
  hiddenSeries = [],
  activeFilters = [],
  markersPeak = false,
  maxDomain,
}) => {
  const [ref, w] = useMeasure<HTMLDivElement>(560);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const padL = 44;
  const padR = 8 + rightLabelWidth;
  const padT = 10;
  const padB = 26;
  const plotW = Math.max(60, w - padL - padR);
  const plotH = height - padT - padB;

  const visSeries = series.filter((s) => !hiddenSeries.includes(s.name));
  const rawMax = Math.max(...yTicks, ...visSeries.flatMap((s) => s.values));
  const maxRaw = maxDomain ?? (logScale ? rawMax * 1.05 : rawMax * 1.12);
  const minRaw = minValue !== undefined ? minValue : logScale ? Math.min(...yTicks) : 0;

  const yPos = (v: number) => {
    if (logScale) {
      const lo = Math.log10(Math.max(1, minRaw || 10));
      const hi = Math.log10(Math.max(lo + 0.1, maxRaw));
      const vv = Math.log10(Math.max(minRaw || 1, v));
      return padT + plotH - ((vv - lo) / (hi - lo)) * plotH;
    }
    const lo = minRaw;
    const hi = maxRaw || 1;
    return padT + plotH - ((v - lo) / (hi - lo)) * plotH;
  };

  const xPos = (i: number) => padL + (i / Math.max(1, labels.length - 1)) * plotW;

  const ticksToDraw =
    xTicks ??
    labels
      .map((l, i) => ({ label: l, index: i }))
      .filter((_, i, arr) => i % Math.ceil(arr.length / 5) === 0 || i === arr.length - 1)
      .map((x) => ({ index: x.index, text: x.label }));

  const handleMove = (e: React.MouseEvent<SVGSVGElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const mx = e.clientX - rect.left - padL;
    const idx = Math.round((mx / plotW) * (labels.length - 1));
    setHoverIdx(Math.max(0, Math.min(labels.length - 1, idx)));
  };

  return (
    <div ref={ref} className="relative w-full select-none">
      <svg width={w} height={height} onMouseMove={handleMove} onMouseLeave={() => setHoverIdx(null)}>
        {yTicks.map((t, i) => {
          const yy = yPos(t);
          return (
            <g key={i}>
              <line x1={padL} y1={yy} x2={w - padR} y2={yy} stroke="#2c323b" strokeWidth={1} />
              <text x={padL - 8} y={yy + 3.5} textAnchor="end" fontSize={10} fill="#b5bec9" style={{ fontFamily: "var(--font-sans)" }}>
                {formatTick(t)}
              </text>
            </g>
          );
        })}
        {ticksToDraw.map((xt, i) => (
          <text
            key={i}
            x={xPos(xt.index)}
            y={height - 7}
            textAnchor={i === 0 ? "start" : i === ticksToDraw.length - 1 ? "end" : "middle"}
            fontSize={10}
            fill="#b5bec9"
            style={{ fontFamily: "var(--font-sans)" }}
          >
            {xt.text}
          </text>
        ))}
        {visSeries.map((s) => {
          const pts = s.values.map((v, i) => `${xPos(i).toFixed(1)},${yPos(v).toFixed(1)}`).join(" ");
          const highlighted = onSelectSeries ? isFilteredMatch(s.filterField, s.name, activeFilters) : true;
          return (
            <g key={s.name} opacity={highlighted ? 1 : 0.2}>
              <polyline
                fill="none"
                stroke={s.color}
                strokeWidth={lineWidth}
                points={pts}
                strokeLinejoin="round"
                className={onSelectSeries ? "cursor-pointer hover:stroke-[2.8]" : ""}
                onClick={(e) => {
                  e.stopPropagation();
                  onSelectSeries?.(s);
                }}
              />
              {markersPeak &&
                s.values.map((v, i) =>
                  v > maxRaw * 0.65 ? (
                    <polygon
                      key={i}
                      points={`${xPos(i)},${yPos(v) - 6} ${xPos(i) - 4},${yPos(v) + 1} ${xPos(i) + 4},${yPos(v) + 1}`}
                      fill={s.color}
                    />
                  ) : null
                )}
            </g>
          );
        })}
        {/* Right-side LogRhythm inline labels */}
        {rightLabels?.map((rl, i) => {
          const lastIdx = labels.length - 1;
          const ly = rightLabels.length === 1 ? yPos(rl.value) + 4 : yPos(rl.value);
          void lastIdx;
          return (
            <text
              key={i}
              x={w - padR + 8}
              y={Math.max(14, Math.min(height - 28, ly + i * 0))}
              fontSize={11}
              fontWeight={500}
              fill={endColor && rightLabels.length === 1 ? endColor : rl.color}
              style={{ fontFamily: "var(--font-sans)" }}
            >
              {rl.text}
            </text>
          );
        })}
        {hoverIdx !== null && (
          <g>
            <line x1={xPos(hoverIdx)} y1={padT} x2={xPos(hoverIdx)} y2={padT + plotH} stroke="#6b7787" strokeWidth={1} strokeDasharray="3 3" />
            {visSeries.map((s) => (
              <circle key={s.name} cx={xPos(hoverIdx)} cy={yPos(s.values[hoverIdx] ?? 0)} r={3.2} fill={s.color} stroke="#0d1014" strokeWidth={1.2} />
            ))}
          </g>
        )}
      </svg>
      {hoverIdx !== null && (
        <div
          className="pointer-events-none absolute z-30 min-w-[180px] max-w-[260px] rounded-[2px] border border-[#3a4554] bg-[#0c1015]/96 px-2.5 py-2 shadow-2xl"
          style={{
            left: Math.min(Math.max(4, xPos(hoverIdx) + 12), w - 250),
            top: 6,
          }}
        >
          <div className="mb-1 text-[11px] font-semibold text-white">{labels[hoverIdx]}</div>
          {visSeries
            .slice()
            .sort((a, b) => (b.values[hoverIdx] || 0) - (a.values[hoverIdx] || 0))
            .slice(0, 6)
            .map((s) => (
              <div key={s.name} className="flex items-center justify-between gap-3 text-[10.5px] py-[1px]">
                <span className="flex items-center gap-1.5 text-[#b9c3ce] truncate">
                  <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: s.color }} />
                  <span className="truncate">{s.name}</span>
                </span>
                <span className="font-mono text-white">{fmtNumLocal(s.values[hoverIdx] || 0)}</span>
              </div>
            ))}
        </div>
      )}
    </div>
  );
};

function fmtNumLocal(n: number) {
  return n.toLocaleString("en-US");
}

/* ======================================
   Splunk Risk Modifiers Over Time (dual axis bar + line)
====================================== */
export const RiskDualAxisChart: React.FC<{
  data: { label: string; subLabel?: string; riskScore: number; count: number }[];
  height?: number;
}> = ({ data, height = 218 }) => {
  const [ref, w] = useMeasure<HTMLDivElement>(420);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const padL = 54;
  const padR = 44;
  const padT = 16;
  const padB = 50;
  const plotW = w - padL - padR;
  const plotH = height - padT - padB;

  const scoreMax = 32000;
  const countMax = 600;
  const colW = plotW / data.length;

  return (
    <div ref={ref} className="relative w-full select-none">
      <svg width={w} height={height} onMouseLeave={() => setHoverIdx(null)}>
        {[0, 16000, 32000].map((t) => {
          const y = padT + plotH - (t / scoreMax) * plotH;
          return (
            <g key={t}>
              <line x1={padL} y1={y} x2={w - padR} y2={y} stroke="#35383e" strokeWidth={1} />
              {t > 0 && (
                <text x={padL - 7} y={y + 3.5} textAnchor="end" fontSize={10} fill="#9aa3af">
                  {t.toLocaleString()}
                </text>
              )}
            </g>
          );
        })}
        {[300, 600].map((t) => {
          const y = padT + plotH - (t / countMax) * plotH;
          return (
            <text key={t} x={w - padR + 7} y={y + 3.5} fontSize={10} fill="#9aa3af">
              {t}
            </text>
          );
        })}
        {/* Vertical axis titles */}
        <text x={10} y={padT + plotH / 2} transform={`rotate(-90 10 ${padT + plotH / 2})`} textAnchor="middle" fontSize={9.5} fill="#a46de2">
          risk_score
        </text>
        <text x={w - 7} y={padT + plotH / 2} transform={`rotate(90 ${w - 7} ${padT + plotH / 2})`} textAnchor="middle" fontSize={9.5} fill="#9aa3af">
          count
        </text>

        {data.map((d, i) => {
          const bx = padL + i * colW + colW * 0.16;
          const bw = colW * 0.68;
          const bh = (d.riskScore / scoreMax) * plotH;
          const isTick = i === 0 || i === 2 || i === 4 || i === 6;
          return (
            <g key={d.label} onMouseEnter={() => setHoverIdx(i)} className="cursor-pointer">
              <rect x={padL + i * colW} y={padT} width={colW} height={plotH} fill={hoverIdx === i ? "rgba(255,255,255,0.035)" : "transparent"} />
              <rect x={bx} y={padT + plotH - bh} width={bw} height={bh} fill={hoverIdx === i ? "#a56bff" : "#8f3df0"} />
              {isTick && (
                <>
                  <text x={padL + i * colW + colW / 2} y={padT + plotH + 14} textAnchor="middle" fontSize={9.5} fill="#c5ccd5">
                    {d.label}
                  </text>
                  {i === 0 && (
                    <text x={padL + i * colW + colW / 2} y={padT + plotH + 26} textAnchor="middle" fontSize={9.5} fill="#c5ccd5">
                      {d.subLabel}
                    </text>
                  )}
                </>
              )}
            </g>
          );
        })}
        <polyline
          fill="none"
          stroke="#cf4bb5"
          strokeWidth={1.8}
          points={data.map((d, i) => `${padL + i * colW + colW / 2},${padT + plotH - (d.count / countMax) * plotH}`).join(" ")}
        />
        {data.map((d, i) => {
          if (d.count > 400) {
            const px = padL + i * colW + colW / 2;
            const py = padT + plotH - (d.count / countMax) * plotH;
            return <polygon key={i} points={`${px},${py - 7} ${px - 5},${py + 2} ${px + 5},${py + 2}`} fill="#d55bc3" />;
          }
          return null;
        })}
        <text x={padL + plotW / 2} y={height - 16} textAnchor="middle" fontSize={9.5} fill="#9aa3af">
          time
        </text>
        {/* Legend */}
        <g transform={`translate(${padL}, ${height - 7})`}>
          <rect x={0} y={-8} width={9} height={9} fill="#8f3df0" />
          <text x={14} y={0} fontSize={10} fill="#c5ccd5">
            risk_score
          </text>
          <line x1={82} y1={-4} x2={100} y2={-4} stroke="#cf4bb5" strokeWidth={2} />
          <text x={105} y={0} fontSize={10} fill="#c5ccd5">
            count
          </text>
        </g>
      </svg>
      {hoverIdx !== null && (
        <div
          className="pointer-events-none absolute z-30 rounded-[2px] border border-[#484d57] bg-[#191b1f] px-3 py-2 text-[11px] shadow-xl"
          style={{ left: Math.min(w - 190, padL + hoverIdx * colW + 10), top: 18 }}
        >
          <div className="mb-1 font-semibold text-white">
            {data[hoverIdx].label} {data[hoverIdx].subLabel || "2022"}
          </div>
          <div className="flex justify-between gap-4 text-[#c7b3ff]">
            <span>risk_score</span>
            <span className="font-mono">{data[hoverIdx].riskScore.toLocaleString()}</span>
          </div>
          <div className="flex justify-between gap-4 text-[#e37bd1]">
            <span>count</span>
            <span className="font-mono">{data[hoverIdx].count}</span>
          </div>
        </div>
      )}
    </div>
  );
};

/* ======================================
   ThreatDefence stacked technique timeline
====================================== */
export interface TGroup {
  label: string;
  color: string;
  values: number[];
  legendShort?: string;
}

export const StackedTimeline: React.FC<{
  times: string[];
  groups: TGroup[];
  height?: number;
  legendShortMap?: Record<string, string>;
  onSelectGroup?: (label: string, field: string) => void;
  activeFilters?: FilterChip[];
  groupField?: string;
}> = ({ times, groups, height = 250, legendShortMap = {}, onSelectGroup, activeFilters = [], groupField = "tactic" }) => {
  const [ref, w] = useMeasure<HTMLDivElement>(700);
  const [hoverT, setHoverT] = useState<number | null>(null);

  const padL = 30;
  const padR = 8;
  const padT = 8;
  const padB = 34;
  const plotW = Math.max(80, w - padL - padR);
  const plotH = height - padT - padB;
  const maxY = 90;
  const yTicks = [20, 40, 60];

  const order = groups.length >= 2 ? [1, 0, ...groups.slice(2).map((_, i) => i + 2)] : groups.map((_, i) => i);
  const stacks = times.map((t, ti) => {
    let acc = 0;
    const segs = order.map((gi) => {
      const g = groups[gi];
      const v = g.values[ti] || 0;
      const seg = { v, start: acc, color: g.color, label: g.label };
      acc += v;
      return seg;
    });
    return { time: t, index: ti, segs, total: acc };
  });

  const xTickTexts = ["15:00", "18:00", "21:00", "00:00", "03:00", "06:00", "09:00", "12:00"];
  const bandW = plotW / times.length;
  const barW = Math.max(4, Math.min(24, bandW * 0.62));

  return (
    <div className="flex w-full items-stretch gap-1">
      <div ref={ref} className="relative min-w-0 flex-1" style={{ height }}>
        <svg width={w} height={height}>
          {/* Y axis label */}
          <text
            x={8}
            y={padT + plotH / 2}
            transform={`rotate(-90 8 ${padT + plotH / 2})`}
            textAnchor="middle"
            fontSize={10}
            fill="#9aa4b0"
          >
            Count
          </text>
          {yTicks.map((t) => {
            const y = padT + plotH - (t / maxY) * plotH;
            return (
              <g key={t}>
                <line x1={padL} y1={y} x2={w - padR} y2={y} stroke="#373c46" strokeWidth={1} />
                <text x={padL - 5} y={y + 3.5} textAnchor="end" fontSize={9.5} fill="#aab3bf">
                  {t}
                </text>
              </g>
            );
          })}
          <line x1={padL} y1={padT + plotH} x2={w - padR} y2={padT + plotH} stroke="#4b525d" strokeWidth={1} />
          {stacks.map((s, i) => {
            const cx = padL + i * bandW + bandW / 2;
            return (
              <g
                key={s.time + i}
                onMouseEnter={() => setHoverT(i)}
                onMouseLeave={() => setHoverT(null)}
                className={onSelectGroup ? "cursor-pointer" : ""}
              >
                <rect x={cx - bandW / 2} y={padT} width={bandW} height={plotH} fill={hoverT === i ? "rgba(255,255,255,0.035)" : "transparent"} />
                {s.segs.map((seg, si) => {
                  if (seg.v <= 0) return null;
                  const h = (seg.v / maxY) * plotH;
                  const y = padT + plotH - (seg.start / maxY) * plotH - h;
                  return (
                    <g key={si}>
                      <rect x={cx - barW / 2} y={y} width={barW} height={Math.max(1, h)} fill={seg.color} stroke="#22252b" strokeWidth={0.6} />
                      {h >= 13 && (
                        <text
                          x={cx}
                          y={y + h / 2 + 3.3}
                          textAnchor="middle"
                          fontSize={9.5}
                          fontWeight={700}
                          fill="#ffffff"
                          style={{ textShadow: "0 1px 1px rgba(0,0,0,0.7)" }}
                        >
                          {seg.v}
                        </text>
                      )}
                    </g>
                  );
                })}
              </g>
            );
          })}
          {xTickTexts.map((txt, i) => {
            const targetH = txt.split(":")[0];
            const idx = times.findIndex((t, ti) => t.startsWith(targetH + ":") && (i === 0 ? ti >= 0 : ti >= [1, 4, 7, 10, 13, 16, 19, 22][i]));
            const useIdx = idx >= 0 ? idx : [1, 4, 7, 10, 13, 16, 19, 22][i];
            const tx = padL + useIdx * bandW + bandW / 2;
            return (
              <text key={i} x={tx} y={padT + plotH + 14} textAnchor="middle" fontSize={9.5} fill="#aab3bf">
                {txt}
              </text>
            );
          })}
          <text x={padL + plotW / 2} y={height - 2} textAnchor="middle" fontSize={10} fill="#9aa4b0">
            Time
          </text>
        </svg>
        {hoverT !== null && (
          <div
            className="pointer-events-none absolute z-40 rounded-[3px] border border-[#4b5565] bg-[#161920]/98 p-2.5 shadow-2xl"
            style={{ left: Math.min(Math.max(0, padL + hoverT * bandW - 90), w - 220), top: 8, width: 214 }}
          >
            <div className="mb-1.5 flex items-center justify-between border-b border-[#2d333e] pb-1 text-[11px] font-semibold text-white">
              <span>{stacks[hoverT].time}</span>
              <span className="font-mono text-[#9cc5ff]">{stacks[hoverT].total} alerts</span>
            </div>
            <div className="max-h-[170px] overflow-hidden">
              {stacks[hoverT].segs
                .filter((s) => s.v > 0)
                .sort((a, b) => b.v - a.v)
                .slice(0, 8)
                .map((s) => (
                  <div key={s.label} className="flex items-center justify-between py-[1px] text-[10.5px]">
                    <span className="flex items-center gap-1.5 text-[#c5cdd8] truncate">
                      <span className="h-2 w-2 shrink-0 rounded-[1px]" style={{ background: s.color }} />
                      <span className="truncate">{s.label}</span>
                    </span>
                    <span className="font-mono font-semibold text-white">{s.v}</span>
                  </div>
                ))}
            </div>
          </div>
        )}
      </div>
      {/* Right side dot legend (matches td Analyst Console) */}
      <div className="hidden w-[158px] shrink-0 flex-col justify-center gap-[5px] pl-1 sm:flex">
        {groups.map((g) => {
          const matched = isFilteredMatch(groupField, g.label, activeFilters);
          return (
            <button
              key={g.label}
              type="button"
              onClick={() => onSelectGroup?.(g.label, groupField)}
              className={`flex items-center gap-2 text-left text-[10.5px] leading-tight transition-opacity hover:text-white ${
                matched ? "text-[#d6dce4]" : "text-[#6e7782] opacity-50"
              }`}
              title={g.label}
            >
              <span className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ background: g.color }} />
              <span className="truncate">{legendShortMap[g.label] || g.legendShort || g.label}</span>
            </button>
          );
        })}
      </div>
    </div>
  );
};

/* ======================================
   Live Global Threat Map (added capability)
====================================== */
const MAP_NODES: { country: string; x: number; y: number; color: string }[] = [
  { country: "United States", x: 232, y: 104, color: "#38bdf8" },
  { country: "Netherlands", x: 458, y: 64, color: "#f59e0b" },
  { country: "Brazil", x: 304, y: 204, color: "#22d3ee" },
  { country: "China", x: 654, y: 112, color: "#ef4444" },
  { country: "South Korea", x: 694, y: 98, color: "#a78bfa" },
  { country: "Germany", x: 474, y: 66, color: "#f97316" },
  { country: "Canada", x: 210, y: 72, color: "#34d399" },
  { country: "France", x: 448, y: 80, color: "#fbbf24" },
  { country: "Japan", x: 708, y: 96, color: "#f472b6" },
  { country: "United Kingdom", x: 434, y: 64, color: "#2dd4bf" },
];

export const WorldThreatMap: React.FC<{
  activeFilters?: FilterChip[];
  onSelect?: (country: string) => void;
}> = ({ activeFilters = [], onSelect }) => {
  const [hover, setHover] = useState<string | null>(null);
  const targets = [
    { name: "United Kingdom DC", x: 434, y: 64 },
    { name: "US-East Primary", x: 238, y: 110 },
    { name: "Frankfurt Hub", x: 470, y: 76 },
  ];
  const originCount = (c: string) => {
    const base: Record<string, number> = {
      "United States": 28400,
      Netherlands: 1900,
      Brazil: 1300,
      China: 2100,
      "South Korea": 960,
      Germany: 880,
      Canada: 1500,
      France: 1180,
      Japan: 790,
      "United Kingdom": 1150,
    };
    return base[c] || 500;
  };

  return (
    <div className="relative w-full">
      <svg viewBox="0 0 860 365" className="w-full" style={{ height: 206 }}>
        {/* Graticule */}
        {Array.from({ length: 17 }, (_, i) => 40 + i * 50).map((x) => (
          <line key={"vx" + x} x1={x} y1={12} x2={x} y2={330} stroke="#1b232d" strokeWidth={0.8} />
        ))}
        {Array.from({ length: 7 }, (_, i) => 40 + i * 46).map((y) => (
          <line key={"hy" + y} x1={40} y1={y} x2={820} y2={y} stroke="#1b232d" strokeWidth={0.8} />
        ))}
        {WORLD_LANDMASSES.map((d, i) => (
          <path key={i} d={d} fill="#1d2733" stroke="#2b3a4b" strokeWidth={1} />
        ))}
        {/* Arcs */}
        {MAP_NODES.map((n, idx) => {
          const t = targets[idx % targets.length];
          const mx = (n.x + t.x) / 2;
          const my = Math.min(n.y, t.y) - 45 - (idx % 3) * 12;
          const match = isFilteredMatch("countryOrigin", n.country, activeFilters);
          return (
            <g key={"arc" + n.country} opacity={match ? 1 : 0.2}>
              <path d={`M ${n.x} ${n.y} Q ${mx} ${my} ${t.x} ${t.y}`} fill="none" stroke={n.color} strokeWidth={1} opacity={0.35} />
              <path d={`M ${n.x} ${n.y} Q ${mx} ${my} ${t.x} ${t.y}`} fill="none" stroke={n.color} strokeWidth={1.4} className="arc-flow" opacity={0.9} />
            </g>
          );
        })}
        {targets.map((t) => (
          <g key={t.name}>
            <rect x={t.x - 4} y={t.y - 4} width={8} height={8} fill="#e2e8f0" stroke="#0ea5e9" strokeWidth={2} />
          </g>
        ))}
        {MAP_NODES.map((n) => {
          const match = isFilteredMatch("countryOrigin", n.country, activeFilters);
          return (
            <g
              key={n.country}
              opacity={match ? 1 : 0.25}
              className="cursor-pointer"
              onMouseEnter={() => setHover(n.country)}
              onMouseLeave={() => setHover(null)}
              onClick={() => onSelect?.(n.country)}
            >
              <circle cx={n.x} cy={n.y} r={10} fill={n.color} opacity={0.18} className="live-dot" />
              <circle cx={n.x} cy={n.y} r={3.6} fill={n.color} stroke="#0b0f14" strokeWidth={1.2} />
            </g>
          );
        })}
      </svg>
      {hover && (
        <div className="pointer-events-none absolute right-2 top-1 rounded border border-[#334152] bg-[#0c1118]/95 px-2.5 py-1.5 text-[11px] shadow-xl">
          <div className="font-semibold text-white">{hover}</div>
          <div className="text-[#93c5fd] font-mono">{fmtK(originCount(hover))} origin events</div>
        </div>
      )}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 px-2 pt-1 text-[10px] text-[#8b97a5]">
        <span className="flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-cyan-400" /> Origin source
        </span>
        <span className="flex items-center gap-1.5">
          <span className="h-2 w-2 bg-slate-200 ring-2 ring-sky-500/60" /> Impacted entity site
        </span>
        <span className="ml-auto text-[#6f7c8c]">Click a source node to filter</span>
      </div>
    </div>
  );
};
