/**
 * Routes filles de la console SOC : Adresses (Alarms), Cas (Cases) et
 * Recherches (Searches) — écrans du redesign, alimentés par l'état du
 * SocLayout (contexte) exactement comme dans l'application d'origine.
 * Les dashboards (/, /detections) et les modules plateforme sont rendus
 * directement par SocLayout / le routeur principal.
 */
import { AlarmsView, CasesView, SearchesView } from "./views/WorkbenchViews";
import { useSoc } from "./SocLayout";

export function AlarmsRoute() {
  const s = useSoc();
  return (
    <AlarmsView
      alerts={s.alerts}
      onInspectAlert={s.onInspectAlert}
      onUpdateAlertStatus={s.onUpdateAlertStatus}
      onBulkStatus={s.onBulkStatus}
      onAddEvidence={s.addEvidence}
      notify={s.notify}
    />
  );
}

export function CasesRoute() {
  const s = useSoc();
  return (
    <CasesView
      cases={s.cases}
      currentCaseId={s.currentCaseId}
      onSelectCase={s.onSelectCase}
      onCreateCase={s.onCreateCase}
      onOpenCaseDrawer={s.onOpenCaseDrawer}
    />
  );
}

export function SearchesRoute() {
  const s = useSoc();
  return (
    <SearchesView
      initialQuery={s.searchQuery}
      onInspectEntity={s.onInspectEntity}
      notify={s.notify}
    />
  );
}
