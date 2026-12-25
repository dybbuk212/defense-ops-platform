/** Trafic sortant par IP source (pfSense). Aucune donnée inventée si vide. */
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { fmtBytes } from '../../lib/format';

export function TopTalkersChart({ talkers }: { talkers: Array<{ ip: string; bytes: number }> }) {
  if (talkers.length === 0) {
    return <p className="py-8 text-center text-sm text-steel-400">pfSense injoignable — aucune mesure de trafic disponible.</p>;
  }
  return (
    <div className="h-64 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={talkers} margin={{ left: 4, right: 8, top: 8, bottom: 4 }}>
          <XAxis dataKey="ip" tick={{ fill: '#8fa3bf', fontSize: 10 }} interval={0} angle={-20} textAnchor="end" height={50} />
          <YAxis tick={{ fill: '#8fa3bf', fontSize: 11 }} tickFormatter={(v: number) => fmtBytes(v)} width={70} />
          <Tooltip
            contentStyle={{ background: '#0d1220', border: '1px solid #1c2537', borderRadius: 8, fontSize: 12 }}
            formatter={(v: number) => [fmtBytes(v), 'octets sortants']}
          />
          <Bar dataKey="bytes" fill="#4cc48a" radius={[4, 4, 0, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
