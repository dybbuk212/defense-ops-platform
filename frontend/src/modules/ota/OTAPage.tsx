/** Paquets signés et déploiement par vagues (5 % → 25 % → 100 %). */
import { useQuery } from '@tanstack/react-query';
import { apiGet } from '../../lib/api';
import { fmtDate } from '../../lib/format';
import { Card } from '../../components/ui/Card';
import { Table } from '../../components/ui/Table';
import { Stat } from '../../components/ui/Stat';
import { ErrorBox, Loading } from '../../components/ui/Loading';
import { RolloutTimeline } from './RolloutTimeline';

export interface OtaPackage {
  version: string;
  channel: string;
  filename: string;
  sha256: string;
  sizeBytes: number;
  publishedAt: string;
  publishedBy: string;
}

export function OTAPage() {
  const pkgs = useQuery({ queryKey: ['ota', 'packages'], queryFn: () => apiGet<{ total: number; packages: OtaPackage[] }>('/ota/packages') });

  return (
    <>
      <div>
        <h1 className="text-xl font-semibold text-steel-200">Mises à jour OTA</h1>
        <p className="text-sm text-steel-400">
          Chaque paquet est signé en Ed25519 et vérifié par le worker <span className="font-mono">ota-distributor</span> à
          chaque téléchargement.
        </p>
      </div>

      {pkgs.isPending && <Loading />}
      {pkgs.error && <ErrorBox error={pkgs.error} />}
      {pkgs.data && (
        <>
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
            <Stat label="Paquets publiés" value={pkgs.data.total} />
            <Stat label="Canal stable" value={pkgs.data.packages.filter((p) => p.channel === 'stable').length} />
            <Stat label="Canal canary" value={pkgs.data.packages.filter((p) => p.channel === 'canary').length} tone="warn" />
          </div>
          <Card title="Paquets">
            <Table head={['Version', 'Canal', 'Fichier', 'SHA-256', 'Publié', 'Par']} empty={pkgs.data.packages.length === 0}>
              {pkgs.data.packages.map((p) => (
                <tr key={p.version}>
                  <td className="font-mono">{p.version}</td>
                  <td>{p.channel}</td>
                  <td className="text-steel-400">{p.filename}</td>
                  <td className="font-mono text-xs text-steel-400">{p.sha256.slice(0, 16)}…</td>
                  <td className="text-steel-400">{fmtDate(p.publishedAt)}</td>
                  <td className="text-steel-400">{p.publishedBy}</td>
                </tr>
              ))}
            </Table>
          </Card>
        </>
      )}

      <RolloutTimeline />
    </>
  );
}
