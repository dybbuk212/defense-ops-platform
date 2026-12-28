/** Génération de rapports (SSP, synthèse exécutive, POA&M) en 4 formats. */
import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { apiGet, apiPost, DEMO } from '../../lib/api';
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

      <OscalExport />
    </>
  );
}

const OSCAL_KINDS = [
  { id: 'ssp', label: 'ssp.json — System Security Plan' },
  { id: 'poam', label: 'poam.json — Plan of Action & Milestones' },
  { id: 'assessment-results', label: 'assessment-results.json — résultats du run' },
] as const;

/** Exports OSCAL (NIST) prêts pour C3PAO, générés depuis la base puis validables par oscal-cli/Trestle. */
function OscalExport() {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState<string | null>(null);

  async function download(kind: (typeof OSCAL_KINDS)[number]['id']) {
    setBusy(kind);
    setError(null);
    setDone(null);
    try {
      const doc = await apiGet<unknown>(`/reports/oscal?kind=${kind}`);
      const blob = new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${kind}.json`;
      a.click();
      URL.revokeObjectURL(url);
      setDone(kind);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(null);
    }
  }

  return (
    <Card title="OSCAL — exports C3PAO (NIST SP 800-171 / CMMC)">
      <p className="mb-3 text-[12px] leading-relaxed text-steel-400">
        Documents OSCAL 1.1 générés depuis les contrôles, résultats et POA&M en base (UUID déterministes).
        Validez-les ensuite avec oscal-cli ou Compliance Trestle avant transmission à l'assesseur.
        {DEMO && ' Indisponible en mode démonstration (lecture seule, pas de base).'}
      </p>
      <div className="flex flex-wrap gap-2">
        {OSCAL_KINDS.map((k) => (
          <Button key={k.id} variant="primary" disabled={DEMO || busy !== null} onClick={() => void download(k.id)}>
            {busy === k.id ? 'Génération…' : k.label}
          </Button>
        ))}
      </div>
      {done && <p className="mt-2 text-[12px] text-ok-400">OK — {done}.json téléchargé.</p>}
      {error !== null && <ErrorBox error={error} />}
    </Card>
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
