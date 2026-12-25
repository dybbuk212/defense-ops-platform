/**
 * Historique des rapports : l'API n'expose pas encore de listing persistant
 * (les fichiers vivent dans REPORTS_DIR). Ce composant affiche donc l'état
 * réel et l'emplacement, plutôt qu'une fausse liste.
 */
import { Card } from '../../components/ui/Card';

export function ReportHistory() {
  return (
    <Card title="Où sont stockés les rapports ?">
      <p className="text-sm text-steel-300">
        Les fichiers sont écrits dans <span className="font-mono">REPORTS_DIR/AAAA-MM-JJ/</span> sur le serveur. Chaque
        génération est inscrite dans la chaîne d'audit (action <span className="font-mono">reports.generate</span>) avec
        son type, son format et sa taille — c'est cette trace qui fait foi, pas une liste en mémoire.
      </p>
      <p className="mt-2 text-xs text-steel-400">
        Sauvegarde : voir <span className="font-mono">docs/RUNBOOKS/backup-restore.md</span>.
      </p>
    </Card>
  );
}
