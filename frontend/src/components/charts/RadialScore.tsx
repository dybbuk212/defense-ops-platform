/** Jauge de conformité : le score, rien que le score (aucune projection). */
export function RadialScore({ score, label }: { score: number; label: string }) {
  const clamped = Math.max(0, Math.min(100, score));
  const radius = 54;
  const circumference = 2 * Math.PI * radius;
  const color = clamped >= 80 ? '#2fa36b' : clamped >= 40 ? '#d99a2b' : '#e2564a';
  return (
    <div className="flex flex-col items-center">
      <svg viewBox="0 0 140 140" className="h-40 w-40" role="img" aria-label={`${label} : ${clamped} %`}>
        <circle cx="70" cy="70" r={radius} fill="none" stroke="#1c2537" strokeWidth="12" />
        <circle
          cx="70"
          cy="70"
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth="12"
          strokeLinecap="round"
          strokeDasharray={`${(clamped / 100) * circumference} ${circumference}`}
          transform="rotate(-90 70 70)"
        />
        <text x="70" y="66" textAnchor="middle" fill="#d3dced" fontSize="24" fontWeight="600">
          {clamped.toFixed(1).replace('.', ',')}
        </text>
        <text x="70" y="86" textAnchor="middle" fill="#8fa3bf" fontSize="11">
          pour cent
        </text>
      </svg>
      <p className="mt-1 text-center text-xs uppercase tracking-wider text-steel-400">{label}</p>
    </div>
  );
}
