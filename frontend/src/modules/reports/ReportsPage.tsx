/** Génération de rapports (SSP, synthèse exécutive, POA&M) en 4 formats. */
import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { apiGet, apiPost } from '../../lib/api';
import { Card } from '../../components/ui/Card';
import { Button } from '../../components/ui/Button';
import { ErrorBox } from '../../components/ui/Loading';

interface GenResult {
  path: string;
  bytes: number;
  format: string;
  downloadUrl: string;
}

const TYPES = [
  { id: 'ssp', label: 'SSP — plan de sécurité système' },
  { id: 'executive', label: 'Synthèse exécutive' },
  { id: 'poam', label: 'POA&M — plan d’action et jalons' },
] as const;

export function ReportsPage() {
  const [type, setType] = useState<(typeof TYPES)[number]['id']>('ssp');
  const [format, setFormat] = useState<'pdf' | 'csv' | 'html' | 'md'>('pdf');
  const [result, setResult] = useState<GenResult | null>(null);

  const generate = useMutation({
    mutationFn: () => apiPost<GenResult>('/reports/generate', { type, format }),
    onSuccess: setResult,
  });

  return (
    <>
      <div>
        <h1 className="text-[18px] font-semibold text-white">Rapports</h1>
        <p className="text-sm text-steel-400">
          Contenu généré exclusivement depuis les preuves importées. Les éléments non vérifiés sont déclarés dans le
          document, jamais omis.
        </p>
      </div>

      <Card title="Générer un rapport">
        <div className="grid gap-3 md:grid-cols-3">
          <div>
            <label className="label" htmlFor="type">
              Type
            </label>
            <select id="type" className="input" value={type} onChange={(e) => setType(e.target.value as typeof type)}>
              {TYPES.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.label}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="label" htmlFor="format">
              Format
            </label>
            <select id="format" className="input" value={format} onChange={(e) => setFormat(e.target.value as typeof format)}>
              <option value="pdf">PDF (impression / signature)</option>
              <option value="csv">CSV (tableur)</option>
              <option value="html">HTML (archive lisible)</option>
              <option value="md">Markdown (revue de diff)</option>
            </select>
          </div>
          <div className="flex items-end">
            <Button variant="primary" onClick={() => generate.mutate()} disabled={generate.isPending}>
              {generate.isPending ? 'Génération…' : 'Générer'}
            </Button>
          </div>
        </div>
        {generate.error && <ErrorBox error={generate.error} />}
        {result && (
          <p className="mt-3 text-sm text-steel-300">
            <span className="text-ok-400">OK</span> — {(result.bytes / 1024).toFixed(1)} Ko ·{' '}
            <a className="text-ok-400 underline" href={result.downloadUrl}>
              télécharger {result.path.split('/').pop()}
            </a>
          </p>
        )}
      </Card>

      <ReportPreview type={type} />
    </>
  );
}

function ReportPreview({ type }: { type: string }) {
  const [md, setMd] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  return (
    <Card
      title="Aperçu Markdown"
      actions={
        <Button
          onClick={async () => {
            setError(null);
            try {
              const res = await apiGet<{ markdown?: string } | string>(`/reports/preview?type=${type}`);
              setMd(typeof res === 'string' ? res : (res.markdown ?? '(aperçu vide)'));
            } catch (err) {
              setError(err);
            }
          }}
        >
          Charger l'aperçu
        </Button>
      }
    >
      {error !== null && <ErrorBox error={error} />}
      <pre className="max-h-96 overflow-auto whitespace-pre-wrap rounded-[3px] bg-night-900 p-3 text-[11px] leading-relaxed text-steel-300">
        {md ?? "Chargez l'aperçu pour voir le contenu exact du rapport avant génération."}
      </pre>
    </Card>
  );
}
