# Intégration du redesign SOC (v2.2.0) — cartographie écran → route → pile cible

Source UX/UI adoptée **telle quelle** : `redesign-defense-ops-dashboard.zip`
(copie conforme dans `frontend/src/modules/soc/`). Le shell de cette
application (navigation principale, barre Live Data, filtres croisés,
drawers, dock LOGS/TASKS, toasts, mode Zen, fenêtre Export HTML) est devenu
le layout applicatif. Seules adaptations : branchement routeur
(onglet ↔ route), menu profil réel (utilisateur connecté, MFA, déconnexion,
badge santé API), liens vers les modules plateforme, et compatibilité
Tailwind 3 / lucide-react 0.416 (CSS `@import "tailwindcss"` v4 remplacé
par la fusion dans `index.css`).

## Écrans du redesign → routes

| Écran redesign | Route | Composant | Données actuelles |
|---|---|---|---|
| Security: Analyst Dashboard | `/` (`?dash=lr`) | `views/AnalystDashboard.tsx` | Jeu démo intégré (`data/socData.ts`) — en mode API réel, mêmes données mockées pour l'instant (voir « Reste à brancher ») |
| Risk Analysis (Enterprise Security) | `/` (`?dash=sp`) | `views/RiskDashboard.tsx` | idem |
| My SOC – All Detections | `/detections` ou `/` (`?dash=td`) | `views/MySocDashboard.tsx` | idem |
| Alarms Workbench | `/alarms` | `views/WorkbenchViews.tsx` → `AlarmsView` | idem (triage/statuts en mémoire locale) |
| Cases & Investigations | `/cases` | `CasesView` (+ Case Drawer) | idem (cas en mémoire locale) |
| Threat Hunt (Searches) | `/searches` | `SearchesView` | idem |
| Reports (vue redesign) | — | `ReportsView` conservée dans les sources, non montée | L'onglet Reports pointe sur la page réelle `/reports` (OSCAL/rapports backend) |

## Modules plateforme (API réelle, inchangés) — barre d'outils SOC

| Module | Route | Source réelle |
|---|---|---|
| Conformité CMMC (posture) | `/compliance` | `GET /audit/overview` (+ santé chaîne d'audit) |
| Incidents | `/incidents`, `/incidents/:id` | `GET /incidents…` (propriétaire = e-mail authentifié) |
| Agents | `/agents` | `GET /agents`, `/agents/summary` (cache Wazuh) |
| Déploiement | `/deploy` | DSC/PowerShell — dry-run par défaut, MFA requis |
| Trafic + webShark | `/traffic` | `GET /traffic/summary` (Suricata/pfSense) + iframe webShark (`?embed=1`) |
| DNS | `/dns` | Unbound (surcharge, overrides) |
| Mises à jour OTA | `/ota` | Distribution signée Ed25519 |
| Assistant IA | `/admin-ai` | Workers AI / règles locales (garde-fous) |
| Rapports | `/reports` | Prévisualisation + génération (OSCAL cible) |

## Pile cible auto-hébergée (raccordement prévu, par écran)

Règle d'exploitation conservée : **l'API Express reste la source de vérité**
(MFA TOTP, verrou dry-run, chaîne d'audit HMAC-SHA256). Les outils
poussent du JSON vers des webhooks ; rien n'est exécuté par le LLM.

| Écran console | Connecteur cible | Règle de raccordement |
|---|---|---|
| Dashboards / Alarms | Wazuh (alertes), Suricata `eve.json` + tshark | Agrégation serveur → mêmes widgets ; SLA calculés côté API |
| Detections / Searches | Velociraptor (hunt/forensique), Wazuh | Recherche = requête Velociraptor planifiée/à la demande, résultats horodatés et signés par la chaîne d'audit |
| Cases | DFIR-IRIS (sync bidirectionnelle), Shuffle (orchestration) | Un cas console ↔ un cas IRIS ; actions Shuffle = playbooks existants (dry-run) |
| Agents / Déploiement | Wazuh agents + Sysmon, DSC (audit→remédiation) | Inventaire déjà branché ; DSC `apply` seulement en dry-run/MFA |
| Trafic / DNS | pfSense CE + Unbound, Nuclei/Amass (scan), webShark | Isolation temporisée ≤ 3600 s + sinkhole DNS, justification ≥ 15 car. (déjà imposée par l'API) |
| Conformité / Reports | OpenVAS (CVSS ≥ 7.0 → POA&M auto), oscal-cli/Trestle | Export OSCAL depuis `/reports` |
| Assistant IA (panneaux) | Ollama/vLLM local (prompts redactés, sortie JSON-schema) | Remplace Cloudflare Workers AI ; aucun privilège d'exécution |

## Reste à brancher (ordre suggéré)

1. Endpoint d'agrégation SOC (`/soc/summary`) alimentant les 3 dashboards
   et le workbench Alarms depuis Wazuh/Suricata (aujourd'hui : jeu démo),
   puis bascule des vues redesign sur ce payload (leurs props sont déjà
   typées : `DashboardCommonProps`).
2. Persistance Cases (API) + synchro DFIR-IRIS ; Evidence Manager branché
   sur le stockage de preuves existant (hash SHA-256 déjà calculé côté API).
3. Client gRPC Velociraptor (collecte à la demande, derrière MFA) —
   l'ingestion par webhook de fin de flow est livrée en v2.3.0.
4. Workflows Shuffle (Suricata → tshark → Ollama → IRIS) à construire
   dans l'UI Shuffle vers les webhooks livrés en v2.3.0.

Livré en v2.3.0 (voir docs/STACK-SELFHOSTED.md) : webhooks HMAC
Suricata/Wazuh/Velociraptor/OpenVAS → incidents/trafic/POA&M, IA locale
Ollama (+ triage JSON redacté des alertes), exports OSCAL
ssp/poam/assessment-results depuis la page Rapports, services
compose profilés (ai/dfir/case/soar/vuln).

## Workflow écrans de l'exploitant

L'exploitant envoie ses captures écran par écran (« wait ») : chaque
capture est mappée ici (écran → route → source de données) **avant**
implémentation, puis la vue correspondante est ajustée. En attendant,
le redesign fourni fait foi pour l'UX/UI.
