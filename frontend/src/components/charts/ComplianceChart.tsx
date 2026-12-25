/** Barres horizontales : score par famille CMMC (données réelles uniquement). */
import { Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import type { Overview } from '../../lib/types';

export function ComplianceChart({ families }: { families: Overview['families'] }) {
  const data = families.map((f) => ({ name: `${f.domain} ${f.family}`, score: f.score, controls: f.controls }));
  return (
    <div className="h-72 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ left: 8, right: 24, top: 4, bottom: 4 }}>
          <CartesianGrid stroke="#1c2537" horizontal={false} />
          <XAxis type="number" domain={[0, 100]} tick={{ fill: '#8fa3bf', fontSize: 11 }} unit=" %" />
          <YAxis type="category" dataKey="name" width={78} tick={{ fill: '#b6c4d8', fontSize: 11 }} />
          <Tooltip
            contentStyle={{ background: '#0d1220', border: '1px solid #1c2537', borderRadius: 8, fontSize: 12 }}
            formatter={(value: number, _name, item) => [`${value} % — ${(item.payload as { controls: number }).controls} contrôles`, 'score']}
          />
          <Bar dataKey="score" radius={[0, 4, 4, 0]} barSize={14}>
            {data.map((d) => (
              <Cell key={d.name} fill={d.score >= 80 ? '#2fa36b' : d.score >= 40 ? '#d99a2b' : '#e2564a'} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
