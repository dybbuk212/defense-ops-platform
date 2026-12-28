# DefenseCompliance

**Plateforme de conformité défense — CMMC 2.0 niveau 2**
Audit technique des postes, supervision Wazuh/Sysmon, gestion d'incidents,
isolation réseau réversible, distribution OTA signée, DNS interne, assistant IA
encadré et rapports auditables.

```
Version 2.9.0 · 2026-12-28 · MIT (voir LICENSE pour les composants tiers)
```

![Tableau de bord](docs/screenshots/dashboard.png)

---

## 1. Ce que fait réellement ce dépôt

| Couche | Contenu | État |
|---|---|---|
| **Script d'audit** | `scripts/meraglim/MeraglimFSO_v4.3-DEFENSE.ps1` — 3089 lignes, 44 contrôles, 6 familles CMMC | `PARSE OK` vérifié, exécuté en mode Audit |
| **Backend** | Node 22 + Express 4.22 + TypeScript strict, 11 modules métier, PostgreSQL | typecheck 0 erreur, 140 tests unitaires + 11 tests d'intégration (baseline PostgreSQL mainteneur, §9), `npm audit` : 0 (arbre unique workspaces) |
| **Frontend** | React 18 + Vite 6 + Tailwind — console SOC redesign (3 dashboards, Alarms/Cases/Searches, dock LOGS/TASKS) + modules plateforme (conformité, incidents, agents, trafic/webShark, déploiement, DNS, OTA, IA), mode démo lecture seule | `vite build` OK, captures sur données réelles, `npm audit` : 0 |
| **Cloudflare** | 3 workers (IA, proxy Wazuh, distribution OTA signée) | `tsc --noEmit` OK, `npm audit` : 0 — **non déployés** |
| **Infrastructure** | 4 workflows CI, pile Docker, Terraform, gabarits pfSense | fichiers fournis (dont pile enclave `docker-compose.enclave.yml` + scripts bootstrap/vérification) — **ni `apply` ni `compose up` exécutés ici** |
| **Binaires tiers** | Sysmon 15.x + agent Wazuh 4.7.3 | empreintes SHA-256 épinglées et vérifiées en CI |

### Ce qui a été **exécuté** dans cet environnement

```
PostgreSQL 17.12 (réel)     → 4 migrations + 2 seeds appliqués
                            → 44 contrôles, 110 pratiques, 34 POA&M, 3 agents, 2 incidents
Backend (port 4100)         → login MFA (TOTP calculé hors ligne) ✓
                            → incident créé, transition open→closed refusée (409) ✓
                            → playbook ransomware en dry-run ✓
                            → isolation pfSense dry-run + justification courte refusée (422) ✓
                            → déploiement apply refusé (409 DRY_RUN_LOCKED), dry-run ✓
                            → 12 rapports (ssp/poam/executive × pdf/csv/html/md) ✓
                            → paquet OTA signé Ed25519 + plan de vagues ✓
                            → chaîne d'audit : HMAC-SHA256, valide (66 entrées au moment du test) ✓
Frontend                    → vite build 949 Ko (264 Ko gzip, Vite 6) ✓
Dépendances                 → npm audit 0 avis sur backend/frontend/3 workers ✓
PowerShell 7.4.6            → 4 fichiers PARSE OK (22 253 jetons pour le script principal) ✓
```

### Ce qui n'a **pas** été exécuté — et ne doit pas être présenté comme validé

| Élément | Raison |
|---|---|
| Appels réels Wazuh / pfSense / Active Directory / WinRM | aucun équipement joignable depuis l'environnement de construction |
| `docker compose up` | Docker indisponible dans cet environnement |
| `terraform apply` | aucun compte cible |
| `wrangler deploy` (3 workers) | aucun compte Cloudflare |
| Installation sur un poste Windows | seuls le parse PowerShell et les empreintes binaires sont vérifiés |
| Tests de charge / pénétration | non réalisés |

Le détail est repris dans [CHANGELOG.md](CHANGELOG.md) et
[SECURITY.md](SECURITY.md).

---

## 2. Démarrage rapide

```bash
git clone <ce-dépôt> defensecompliance && cd defensecompliance

# Monorepo npm workspaces (backend + frontend + 3 workers) : un seul
# `npm ci` à la racine installe tout, un seul package-lock.json.
# Prérequis : Node >= 22.19 (voir .nvmrc).
npm ci

# 1. Base + API
createdb defense
export DATABASE_URL=postgres://defense:defense@localhost:5432/defense
export AUDIT_HMAC_KEY="$(openssl rand -hex 32)"
export JWT_SECRET="$(openssl rand -hex 32)"
npm run migrate && npm run seed
npm run dev:api        # http://localhost:4000

# 2. Interface (terminal séparé)
npm run dev:web        # http://localhost:5173

# 3. Sans backend (démonstration en lecture seule, données réelles capturées)
VITE_DEMO=1 npm run dev:web
```

Premier compte : `ADMIN_EMAIL` / `ADMIN_PASSWORD` passés à `npm run seed`
(12 caractères minimum). Activez la MFA immédiatement : `POST /api/auth/mfa/setup`
puis `POST /api/auth/mfa/verify` — sans elle, les actions d'écriture renvoient
`403 MFA_REQUIRED`.

### Avec Docker

```bash
cp .env.example .env      # remplir POSTGRES_PASSWORD, JWT_SECRET, AUDIT_HMAC_KEY
docker compose -f infra/docker/docker-compose.yml up -d --build
docker compose -f infra/docker/docker-compose.yml exec api node backend/dist/database/migrate.js up
```

Détails : [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

---

### Périmètre : appliance mono-enclave (mono-tenant assumé)

Une instance déployée = **une enclave CUI d'un seul titulaire** : un
`REPORT_ORG_NAME`, une base, un jeu de secrets par déploiement. L'isolement
entre clients est **physique** (une pile par enclave, secrets distincts),
pas logique : il n'y a ni `tenant_id`, ni RLS, ni export multi-clients —
volontairement. C'est le modèle « appliance par enclave » des SSP CMMC
classiques, et il évite de transformer le produit en service SaaS (qui
exigerait sa propre autorisation). Servir plusieurs titulaires derrière une
seule instance exigerait d'abord un cloisonnement par `enclave_id` sur
toutes les tables opérationnelles : hors périmètre actuel, ne pas le
promettre en évaluation.

## 3. Arborescence

```
.
├── scripts/
│   ├── meraglim/            script d'audit v4.3-DEFENSE + config/ + docs/
│   ├── sysmon/              sysmon64.exe + 2 profils XML + Eula.txt
│   ├── wazuh/               MSI agent 4.7.3 + ossec.conf.template + décodeurs
│   └── deploy/              install-all / uninstall-all / health-check (.ps1)
├── backend/                 API Express + TS (src/{config,middleware,services,modules,database})
├── frontend/                React + Vite (src/modules/{dashboard,incidents,admin-ai,…})
├── cloudflare/              workers/{ai-gateway,wazuh-proxy,ota-distributor}, D1, Access
├── .github/                 workflows CI/CodeQL, dependabot.yml, codeql/codeql-config.yml
├── infra/                   docker, terraform, pfsense
├── docs/                    ARCHITECTURE, DEPLOYMENT, SSP, POAM, C3PAO, RUNBOOKS, diagrams
├── examples/                artefacts réels d'exécution (derived/*.json, checklist auditeur)
└── tools/verify-configs.mjs vérification JSON/XML/empreintes sans dépendance
```

---

## 4. Modules

| Module | Ce qu'il fait | Garde-fou principal |
|---|---|---|
| `audit` | import d'exécutions, score CMMC, POA&M, chaîne d'audit | import refuse tout résultat inconnu ; `audit_log` append-only en base |
| `ad` | inventaire LDAP, comptes inactifs, activation/désactivation | liste explicite de ce qui n'a pas pu être vérifié (MFA, LAPS) |
| `agents` | inventaire Wazuh/Sysmon, redémarrages | affiche la source (`db` vs live) et l'obsolescence |
| `deploy` | 5 étapes WinRM (Wazuh, Sysmon, durcissement) | `DEPLOY_DRY_RUN=true` par défaut, MFA, apply explicitement armé |
| `incidents` | cycle NIST 800-61, 3 playbooks, journal | transitions contraintes : clôture impossible sans `recovered` |
| `ai` | assistant conformité (Workers AI, repli règles locales) | garde-fous entrée/sortie, aucune exécution, échanges hachés |
| `traffic` | pfSense + Suricata, isolation de poste | dry-run par défaut, justification ≥ 15 car., durée ≤ 3600 s, rollback auto |
| `ota` | paquets signés Ed25519, vagues 5 %/25 %/100 % | signature vérifiée à chaque téléchargement ; vague suspendue si échecs |
| `dns` | overrides Unbound, blocage de domaines | push refusé si non configuré (pas de fausse confirmation) |
| `reports` | SSP, POA&M, synthèse exécutive (PDF/CSV/HTML/MD) | sections non disponibles marquées « (non disponible : clé) » |

---

### Console d'exploitation

`GET /api/dashboard/summary` agrège, en lecture seule, les modules `audit`,
`agents`, `reports`, `incidents`, `ota`, `dns` et la chaîne d'audit. Il ne
recalcule rien de son côté : il recompose des valeurs déjà dérivées par ces
modules, et transmet à l'interface les limites d'interprétation (`caveats`).

---

## 5. Modèle de sécurité en une page

1. **Le LLM ne touche jamais l'infrastructure.** Il reçoit des agrégats, ses
   sorties sont filtrées, rien n'exécute sa réponse.
2. **Toute action destructive est opt-in, bornée, réversible et tracée.**
   L'isolation réseau est le cas d'école : justification écrite, durée maximale,
   rollback programmé, notification critique si le rollback échoue.
3. **La preuve prime sur la déclaration.** Le score affiché est calculé
   (`PASS / contrôles évalués`), la chaîne d'audit est chaînée et le hash de
   chaque entrée dépend du précédent.
4. **Les secrets de démonstration bloquent le démarrage.** En production, un
   `change-me` restant dans la configuration empêche l'API de démarrer
   (`productionSafetyIssues()`).
5. **Ce qui n'est pas vérifié est affiché.** `notCoveredByScript`, `pfReachable`,
   `provider: local-rules`, `(non disponible : …)` — jamais de valeur inventée.

---

## 6. Captures

| Tableau de bord | Incidents | Flotte |
|---|---|---|
| ![](docs/screenshots/dashboard.png) | ![](docs/screenshots/incidents.png) | ![](docs/screenshots/agents.png) |

| Trafic & isolation | Rapports | Assistant IA |
|---|---|---|
| ![](docs/screenshots/traffic.png) | ![](docs/screenshots/reports.png) | ![](docs/screenshots/admin-ai.png) |

| Assistant de déploiement — plan | Assistant de déploiement — résultats |
|---|---|
| ![](docs/screenshots/deploy-plan.png) | ![](docs/screenshots/deploy-result.png) |

Le plan de déploiement est construit à partir du bloc `param()` du script réel :
un drapeau inventé est refusé côté API, et les résultats affichés sont ceux que
l'API a renvoyés (dry-run par défaut). Voir [docs/DEPLOY-WIZARD.md](docs/DEPLOY-WIZARD.md).

![Console d'exploitation](docs/assets/ops-console.png)

La **console d'exploitation** (`/ops-console.html`, voir [docs/OPS-CONSOLE.md](docs/OPS-CONSOLE.md))
lit `GET /api/dashboard/summary` : provenance de l'exécution, conformité par
famille et par phase, POA&M, parc Wazuh, chaîne d'audit, incidents, OTA. Chaque
valeur sort de la base ; aucune série n'est simulée côté navigateur.

Captures réalisées avec `VITE_DEMO=1` sur des données **réellement extraites de
l'API** (base migrée + seeds + exécution d'audit importée). Le bandeau
« mode démonstration — lecture seule » est affiché dans ce cas ; en mode
connecté il est remplacé par l'état de santé de l'API.

---

## 7. Diagrammes

| Architecture | Chaîne de preuve | Réponse à incident |
|---|---|---|
| ![](docs/diagrams/architecture.png) | ![](docs/diagrams/data-flow.png) | ![](docs/diagrams/incident-flow.png) |

---

## 8. Documentation

* [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — composants, flux, frontières de confiance, modes de défaillance
* [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — Docker, manuel, Cloudflare, D1, vérification
* [docs/SSP.md](docs/SSP.md) · [docs/POAM.md](docs/POAM.md) · [docs/C3PAO-AUDIT-GUIDE.md](docs/C3PAO-AUDIT-GUIDE.md)
* [docs/VERIFICATION.md](docs/VERIFICATION.md) — journal de vérification (commandes + résultats réels)
* [docs/C3PAO-READINESS-SUMMARY.md](docs/C3PAO-READINESS-SUMMARY.md) — synthèse de préparation C3PAO (comptabilité des 110 pratiques, bundle d'artefacts)
* [docs/DGSSI-HOMOLOGATION-COVER-SHEET.md](docs/DGSSI-HOMOLOGATION-COVER-SHEET.md) — fiche de synthèse homologation SSI (Loi 05-20 / DNSSI, correspondance provisoire assumée)
* [docs/OPERATIONS-GOVERNANCE.md](docs/OPERATIONS-GOVERNANCE.md) — four-eyes POA&M/attestations, import CVE→POA&M, alerting webhook/SMTP, preuve de sauvegarde quotidienne
* [docs/SECURITE-DEPENDANCES.md](docs/SECURITE-DEPENDANCES.md) — audit des dépendances et revue d'un patch externe
* [docs/SECRETS.md](docs/SECRETS.md) — gestion et rotation des secrets (backend, workers, postes)
* [docs/CODE-SCANNING.md](docs/CODE-SCANNING.md) — traitement des alertes CodeQL et Dependabot (corrections, motifs enregistrés)
* [docs/OPS-CONSOLE.md](docs/OPS-CONSOLE.md) — console d'exploitation : source de chaque panneau, mode hors ligne
* [docs/DEPLOY-WIZARD.md](docs/DEPLOY-WIZARD.md) — assistant de déploiement : plan vérifié contre le script, dry-run
* [docs/REVUE-INTEGRATION-v4.3.md](docs/REVUE-INTEGRATION-v4.3.md) — revue de la proposition d'intégration v4.3 (ce qui est retenu, ce qui est refusé, preuves)
* [docs/RUNBOOKS/](docs/RUNBOOKS/) — réponse à incident, sauvegarde/restauration, reprise après sinistre
* [scripts/meraglim/docs/GUIDE_DEFENSE_Compliance.md](scripts/meraglim/docs/GUIDE_DEFENSE_Compliance.md) — mode d'emploi du script
* [scripts/meraglim/docs/AUDIT_v4.3-DEFENSE_revue.md](scripts/meraglim/docs/AUDIT_v4.3-DEFENSE_revue.md) — revue du script, réserves incluses

---

## 9. Vérifications reproductibles

```bash
node tools/verify-configs.mjs                  # JSON, XML, YAML, empreintes binaires
npm run typecheck                              # 5 workspaces, 0 erreur
npm test                                       # tests unitaires backend
npm run test:integration                       # nécessite PostgreSQL (voir baseline ci-dessous)
npm run build:full                             # export mono-fichier (frontend/dist-full)
npm run verify:powershell                      # nécessite PowerShell 7 (parse des scripts .ps1)
```

Résultats mesurés le 2026-12-28 (v2.9.0, environnement de build, Node 22.24.0) :

```
JSON valides : 46 · XML équilibrés : 5 · YAML sans tabulation : 10 · Binaires conformes : 2
typecheck : 0 erreur (backend, frontend, 3 workers)
tests unitaires : 140 pass / 0 fail
export mono-fichier : 1 151,24 kB (gzip 348,92 kB)
npm audit : 0 vulnérabilité
```

Baseline mainteneur (campagne v2.4.0, inchangée — à rejouer sur l'infrastructure cible) :
tests d'intégration PostgreSQL 17.12 : 11 pass / 0 fail · chaîne d'audit HMAC vérifiée
(66 entrées lors de cette campagne) · PowerShell 7.4.6 : 4 fichiers PARSE OK
(22 253 jetons pour MeraglimFSO) · référentiel : 110 pratiques CMMC, 44 contrôles
techniques du script (comptabilité complète des pratiques : voir `docs/VERIFICATION.md`,
addendum v2.6.0, et SSP §7).

**FIPS (SC.L2-3.13.11)** : `REQUIRE_FIPS_CRYPTO=true` (alias court accepté : `REQUIRE_FIPS=true`) en production refuse le démarrage
si le module crypto de Node n'est pas en mode FIPS validé (`--enable-fips` /
`OPENSSL_CONF` sur un hôte FIPS) ; `/api/health` expose `cryptoFips` et `fipsRequired`.
Défaut `false` : les déploiements existants ne changent pas de comportement.

Non exécuté faute d'infrastructure cible dans l'environnement de build : appels live
Wazuh / pfSense / Active Directory / WinRM, `docker compose up` complet,
`terraform apply`, `wrangler deploy`, tests de charge et de pénétration.
Détail exécuté/non exécuté : `docs/VERIFICATION.md`.

---

## 10. Licence

MIT pour le code de ce dépôt. Sysmon (Microsoft EULA) et l'agent Wazuh (GPLv2)
conservent leurs licences respectives — voir [LICENSE](LICENSE).
