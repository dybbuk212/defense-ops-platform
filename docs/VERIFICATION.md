# Journal de vérification

Tout ce qui suit a été **exécuté** dans l'environnement de construction le
2026-12-25 (Node 20.20.2, PostgreSQL 17.12, PowerShell 7.4.6, Linux x86-64).
Les commandes sont reproductibles telles quelles.

---

## 1. Chaîne de compilation et de tests

| # | Commande | Résultat |
|---|---|---|
| 1 | `cd backend && tsc --noEmit` | **0 erreur** |
| 2 | `cd backend && npm test` | **33 pass / 0 fail** |
| 3 | `cd backend && npm run test:integration` | **9 pass / 0 fail** |
| 4 | `cd frontend && tsc --noEmit` | **0 erreur** |
| 5 | `cd frontend && VITE_DEMO=1 vite build` | **succès** — 949,21 kB JS (263,94 kB gzip) avec Vite 6.4.6 ; le bundle grossit avec react-router 7 (635 kB avant) |
| 6 | `tsc --noEmit` dans les 3 workers | **0 erreur** ×3 |
| 7 | `node tools/verify-configs.mjs` | JSON 39 valides · XML 5 équilibrés · YAML 7 · 2 binaires conformes |
| 8 | `pwsh /tmp/parse.ps1` sur `scripts/` | **4 fichiers PARSE OK** (install-all 686 j., uninstall 436 j., health-check 448 j., MeraglimFSO 22 253 j.) |

| 9 | `npm audit` (backend, frontend, 3 workers) | **0 avis** — 11 / 6 / 6 avant la passe du 2.0.1 |

### Note sur le test #2

Le test « verify() » a d'abord échoué **quand `DATABASE_URL` était défini**
(18/19) : il supposait qu'aucune base n'était joignable. Le test a été rendu
hermétique (il accepte les deux environnements et vérifie le contrat dans
chacun). Il s'agit d'un défaut de test, pas du code applicatif — consigné ici
plutôt que corrigé en silence.

---

## 2. Base de données réelle (PostgreSQL 17.12)

| Vérification | Valeur |
|---|---|
| tables créées | 24 + `schema_migrations` |
| pratiques CMMC | 110 |
| contrôles rattachés | 44 |
| résultats d'évaluation | 44 |
| POA&M | 34 |
| agents | 3 |
| utilisateurs | 1 (admin avec MFA) |

---

## 3. Parcours API de bout en bout (18 étapes, `200/201` attendus)

Extrait de la sortie réelle :

```
1. login MFA             → 200 role=admin mfa=True
2. POA&M update          → 200 status=InProgress pct=40
3. incident créé         → 201 id=INC-2026-0002
4. transition interdite  → 409 open → closed
5. transition autorisée  → 200 status=investigating phase=detection
6. playbook dry-run      → 200 étapes=5
7. isolation dry-run     → 201 token=rb_… rollback à +10 min
8. justification courte  → 422 validation échouée
9. apply bloqué          → 409 DRY_RUN_LOCKED
10. déploiement dry-run  → 201 statut=success étapes=5
11. rapports             → 12 fichiers (ssp/executive/poam × pdf/csv/html/md),
                           1 081 à 12 234 octets
12. OTA publish          → 201 signature Ed25519 + sha256
13. OTA plan             → 201 vagues canary/pilot/broad
14. DNS push pfSense     → 201 « push désactivé » (pas de fausse confirmation)
15. DNS local            → 201 wazuh2.corp.local → 10.0.0.11
16. chaîne d'audit       → 200 valide=True entrées=66 mode=hmac-sha256
17. IA (repli local)     → 200 provider=local-rules
18. garde-fou IA         → 200 bloqué=True règle=prompt-injection
```

Points d'honnêteté observés :

* l'étape 8 prouve que la validation refuse une justification trop courte
  (422) — pas un succès déguisé ;
* l'étape 9 prouve que l'action potentiellement destructive est bloquée en
  configuration par défaut ;
* l'étape 14 prouve que le module DNS **n'affirme pas** avoir poussé une règle
  quand pfSense n'est pas configuré ;
* l'étape 17 prouve que la panne du worker IA ne casse pas le service.

---

## 4. Frontend

| Élément | Valeur |
|---|---|
| modules d'écran | 9 |
| captures générées | 6 (`docs/screenshots/`) via Playwright |
| erreurs console | 0 |
| source des données des captures | fixtures extraites de l'API réelle (`frontend/public/demo/*.json`) |

---

## 5. Ce que ce journal ne prouve pas

* Aucun appel réel à Wazuh, pfSense, Active Directory ou WinRM n'a eu lieu :
  les clients renvoient des erreurs de connexion gérées, pas des données.
* `docker compose up`, `terraform apply`, `wrangler deploy` : **non exécutés**.
* Aucune installation sur poste Windows : le parse PowerShell et les empreintes
  binaires sont vérifiés, pas l'exécution.
* Les 34 POA&M et le score de 15 % proviennent du dossier `examples/derived/`,
  qui est une exécution réelle du script en mode Audit sur un poste de
  laboratoire — pas d'un environnement de production.

---

## 6. Passe de sécurité du 2026-12-25 (version 2.0.1)

| Vérification | Avant | Après |
|---|---|---|
| `npm audit` backend | 11 avis (4 high) | **0** |
| `npm audit` frontend | 6 avis (1 critical) | **0** |
| `npm audit` workers (×3) | 6 avis chacun | **0** |
| Lecture arbitraire `?path=/etc/passwd` | **200 + fichier** | 404 |
| Import `dir=/etc` | lecture tentée | refusée (`PATH_OUTSIDE_ROOT` / `MFA_REQUIRED`) |
| Tests unitaires | 19 | **28** |
| Tests d'intégration | 7 | **9** |

Détail, y compris la revue du patch externe proposé et de ses défauts :
[docs/SECURITE-DEPENDANCES.md](SECURITE-DEPENDANCES.md).

---

## 7. Passe du 2026-12-25 (version 2.0.2)

| Vérification | Résultat |
|---|---|
| `npm audit` (backend, frontend, 3 workers) | **0 avis** |
| `tsc --noEmit` backend / frontend / 3 workers | **0 erreur** |
| Tests unitaires | **33 / 33** |
| Tests d'intégration | **9 / 9** |
| Rapport POA&M généré (`POST /api/reports/generate`) | section organisationnelle présente : 22 pratiques, colonnes propriétaire/échéance `____` |
| Export CSV POA&M | colonne `source` : `technique` (34 lignes) + `organisationnel` (22 lignes) |
| `wrangler --version` | 4.177.0 sur Node 22.19.0 (Node 20 : refus explicite) |
| `wrangler deploy --dry-run` | succès sans compte Cloudflare (bundling vérifié) |
| `wrangler deploy --env production --dry-run` | **avertissement** : aucun `[env.production]` dans `wrangler.toml` → `--env production` est un leurre dans ce dépôt |

### Vérifications négatives (ce qui a été réfuté)

| Affirmation externe | Test | Résultat |
|---|---|---|
| Le SQL POA&M proposé fonctionne | `psql … FROM audit_records r JOIN deployments d ON …` | `ERROR: relation "audit_records" does not exist` ; `deployments` n'a pas de colonne `org_id` |
| `npm run ts-node scripts/generate-poam.ts` | exécution | `npm error Missing script: "ts-node"` (ts-node absent, tsx utilisé) |
| Le script POA&M proposé écrit un fichier | `__dirname` en ESM | `undefined` — le backend est `"type": "module"` |
| `isolateHost(ip, justification)` borne la durée | exécution JS | la justification atterrit dans `durationSeconds` → `Number(...)` = `NaN` → aucune borne de rollback |
| Les routes `POST /api/incidents/simulate`, `/contain`, `GET /api/audit/verify` existent | inventaire des routes | inexistantes (réelles : `/api/incidents/:id/transition`, `/api/traffic/isolate`, `/api/audit/chain`) |

## 8. Passe du 2026-12-25 (version 2.0.3) — alertes CodeQL et Dependabot

Traitement des 25 alertes CodeQL et 28 alertes Dependabot ouvertes sur `main`.
Le détail des corrections et des motifs est dans `docs/CODE-SCANNING.md` ; ce
tableau ne recense que ce qui a été **mesuré**.

| Vérification | Résultat |
|---|---|
| `tsc --noEmit` backend / frontend / 3 workers | **0 erreur** |
| Tests unitaires | **40 / 40** (7 nouveaux dans `tests/unit/guards.test.ts`) |
| Tests d'intégration | **11 / 11** (2 nouveaux : console, CSRF) |
| `npm audit` (backend, frontend, 3 workers) | **0 avis** |
| `GET /api/dashboard/summary` sur la base réelle | 200 ; `provenance.runId = 3125cf39` ; 110 pratiques = 8 couvertes + 20 avec réserve + 0 non couvertes + 82 non conclues ; 22 organisationnelles ; 14 domaines |
| Console `/ops-console.html` (Playwright, 1600 × 1200) | connexion réelle, 0 erreur console, 12 panneaux alimentés |
| En-têtes de sécurité — refus CSRF | `POST` avec `Origin: https://attaquant.example` → **403 `CSRF_ORIGIN`** (auparavant : 500 par le middleware CORS) |
| Limiteur cloisonné | le quota `login` (10/15 min) n'est plus consommé par les appels d'API du même IP |
| `launch-editor` / `@fastify/busboy` présents dans les lockfiles | **0 occurrence** dans les 5 `package-lock.json` |
| `undici` installé | **8.13.1** (plages citées : `<= 6.29.0`) |

### Défauts trouvés en passant (et corrigés)

| Défaut | Preuve | Correction |
|---|---|---|
| `safeUnbind()` du service LDAP s'appelait elle-même | lecture du code : `try { safeUnbind(client) }` | récursion supprimée ; la connexion est réellement fermée (`client.unbind`) — sinon fuite de descripteurs à chaque appel AD |
| CORS : origine inconnue → **500** | test d'intégration CSRF : `500 !== 403` | le middleware CORS ne jette plus ; le refus explicite vient de `requireSameOrigin` (403) |
| Compteurs de limitation partagés | `rateLimit()` sans espace de noms | `name` obligatoire par routeur + purge des seaux inactifs |
| Journal de démarrage passant des champs de configuration | `server.ts` avant correction | scalaires explicites uniquement (`allowedOrigins` = nombre) |

### Ce que cette passe ne prouve pas

Les alertes ne peuvent pas être marquées « fermées » depuis cet environnement :
il n'y a pas d'accès à l'API GitHub. Les corrections sont dans le code et
testées ; la fermeture des alertes se **constate** dans *Security* après
publication, elle ne se déclare pas.

## 9. Passe du 2026-12-25 (version 2.0.4) — assistant de déploiement v4.3

| Vérification | Résultat |
|---|---|
| `tsc --noEmit` backend / frontend / 3 workers | **0 erreur** |
| Tests unitaires | **52 / 52** (12 nouveaux : `deploy-plan.test.ts`) |
| Tests d'intégration | **11 / 11** |
| `npm audit` (5 arbres) | **0 avis** |
| `POST /api/deploy/plan` — plan nominal | `200`, commande produite, **10 à 15 drapeaux vérifiés** contre `param()`, 0 inconnu |
| `POST /api/deploy/plan` — proxy sans adresse | `422`, `PROXY_SERVER_INVALID` |
| `POST /api/deploy/plan` — option inventée (`enableCertRevocation`) | `422`, `Unrecognized key` (schéma `.strict()`) |
| `POST /api/deploy/plan` — profil hors `param()` | `422`, `Invalid option: expected one of « DefenseStandard »…` |
| `POST /api/deploy/execute` — mode `dry-run` | `201`, 5 étapes `ok`, sorties `[dry-run] commande NON exécutée` |
| `POST /api/deploy/execute` — mode `apply` avec `DEPLOY_DRY_RUN=true` | `409 DRY_RUN_LOCKED` (garde-fou inchangé) |
| Interface `/deploy` (Playwright, 1500 × 1300, compte MFA réel) | plan affiché, exécution dry-run, 0 erreur JS |
| Étape 4 du profil `DefenseStandard` | commande corrigée : `-OutputRoot` (les anciens `-OutputDirectory` / `-NonInteractive` n'existent pas) |
| Paramètres du guide du script | 0 paramètre inexistant après réécriture (test dédié) |
| Secrets et configuration | `.env.example`, `config/index.ts`, `crypto.service.ts`, `auth.ts` et les 3 `wrangler.toml` **inchangés** (empreintes identiques avant/après) |

### Vérifications négatives (proposition d'intégration externe)

| Affirmation | Test | Résultat |
|---|---|---|
| `z.string().ip()` valide une IP | exécution sous zod 4.6.7 | `TypeError: z.string(...).ip is not a function` |
| `INSERT INTO deployments (hostname, run_id, proof_path, created_at)` | schéma réel de `deployments` | ces colonnes n'existent pas |
| `-EnableStrictCertRevocation` est un paramètre du script | bloc `param()` | inexistant ; le contrôle de révocation est toujours évalué |
| `require('crypto')` fonctionne dans le backend | fichier `.mjs` en `"type":"module"` | `ReferenceError: require is not defined in ES module scope` |
| Les composants `@/components/ui/card`, `Select`, `Checkbox` existent | inventaire du dossier `ui/` | absents (et aucun alias `@/`) : le fichier ne compile pas |
| Les tuiles « 12/65, 8/65, 5 endpoints » reflètent le parc | `SELECT count(*) FROM agents` | 3 agents, aucune colonne par poste : chiffres inventés |

### Ce que cette passe ne prouve pas

Aucun déploiement réel : le client WinRM n'a jamais joint un hôte Windows depuis
cet environnement, et `pwsh` n'y est pas disponible (le parse des 4 scripts
`.ps1` date de la passe 2.0.2, fichiers inchangés depuis).


---

## Addendum v2.6.0 — 2026-12-28 (environnement de build Node 22.24.0)

Exécuté :

| Vérification | Résultat |
|---|---|
| `npm run typecheck` (5 workspaces) | **0 erreur** |
| `npm test` (unitaire) | **89 pass / 0 fail** (dont +5 FIPS/couverture) |
| `node tools/verify-configs.mjs` | JSON 46 · XML 5 · YAML 9 · binaires 2 |
| `npm run build:full` | mono-fichier 1 131,52 kB (gzip 344,03 kB), 0 erreur de page (Playwright, `file://`) |
| Garde FIPS `isFipsCryptoEnabled` / `productionSafetyIssues` | `getFips()=1` requis seulement si `REQUIRE_FIPS_CRYPTO=true` ; injection de test déterministe couverte ; sur l'environnement de build `getFips()` vaut 0 (non-FIPS, honnêtement rapporté par `/api/health.cryptoFips`) |
| Comptabilité de couverture `summarizePracticeCoverage` | union technique ∪ organisationnel sans double comptage, `unaccountedIds` explicites (testé) |
| SSP markdown §1/§7 + OSCAL props | déclaration de couverture chiffrée + annexe des 22 pratiques organisationnelles (`practices-non-adressables.json`) rendues dans le SSP ; côté OSCAL, props `practices-total` / `practices-technical-coverage` / `organizational-practice` (preuve attendue en `remarks`), `control-implementations` inchangés (validité catalogue préservée) |

Non exécuté (inchangé) : validation CMVP du provider OpenSSL de l'hôte cible
(FIPS OS — Ubuntu Pro FIPS / RHEL, hors périmètre applicatif), mapping au niveau
objectif NIST SP 800-171A des 110 pratiques (travail d'évaluation C3PAO, pas de
l'outillage), et les exécutions live listées en §9 du README.


## Addendum 2.6.1 (2026-12-28) — correctifs CodeQL #34–#52

Typecheck 0 erreur (5 workspaces), tests backend **104/104** (+6
`codeql-261`), `verify:configs` cohérent, smoke API : health `2.6.1`,
`dryRun:true` (mode dégradé sans base, comme précédemment). Détail des
dispositions par alerte : `docs/CODE-SCANNING.md` §8. Les alertes résiduelles
éventuelles après republication relèveront du classement motivé dans
l'onglet *Security* (ou de la désactivation du *Default setup* CodeQL, voir
l'avertissement en tête de `CODE-SCANNING.md`) — non vérifiable depuis cet
environnement, sans jeton GitHub.


## Addendum 2.6.2 (2026-12-28) — restes CodeQL #46/#47/#53–#58

Typecheck 0 erreur (5 workspaces), tests backend **104/104** (inchangés,
gardes de chemins simplifiées sans changement de comportement),
`verify:configs` cohérent, smoke API health `2.6.2`. Détail et limite
connue (Default setup CodeQL à désactiver côté GitHub pour que
`paths-ignore`, exclusions et suppressions s'appliquent — non vérifiable
depuis cet environnement) : `docs/CODE-SCANNING.md` §8.1.


## Addendum 2.7.0 (2026-12-28) — gouvernance métier

Typecheck 0 erreur (backend + frontend), tests backend **114/114** (+10
`business-governance` : décisions pures du gate, classification de fraîcheur,
validation des attestations), `verify:configs` cohérent, smoke API health
`2.7.0`. Migrations 006/007/008 non exécutées contre un PostgreSQL réel dans
cet environnement (migrate jest de syntaxe via le runner habituel uniquement) —
à appliquer sur l'enclave cible (`npm run migrate`) avant usage des nouveaux
endpoints. Les identifiants DNSSI du seed 007 sont provisoires (revue
externe, non vérifiés contre le référentiel DGSSI officiel).


## Addendum 2.8.0 (2026-12-28) — enclave complète & import JSON direct

Exécuté dans l'environnement de build (Node 22.24.0) :

| Vérification | Résultat |
|---|---|
| `npm run typecheck` (5 workspaces) | **0 erreur** |
| `npm test` (unitaire) | **118 pass / 0 fail** (+4 `audit-import-bundle` : normalisation FAIL→FAILED, validation pure, schéma HTTP) |
| `node tools/verify-configs.mjs` | JSON 46 · XML 5 · **YAML 10** (compose enclave ajouté) · binaires 2 |
| Parse YAML `docker-compose.enclave.yml` | OK (7 services) |
| `bash -n tools/bootstrap-enclave.sh tools/verify-live-enclave.sh` | OK |
| Parse PowerShell 7.4.6 (téléchargé pour l'occasion ; le `verify:powershell` npm casse son quoting sous `sh`, parse direct utilisé) | **5/5 scripts PARSE OK**, dont le nouveau `Invoke-LiveAuditSmokeTest.ps1` (1 972 jetons) |
| Conversion smoke test (pwsh, preuve synthétique, `-SkipImport`) | OK — dernier enregistrement par contrôle gagnant, `FAIL→FAILED`, `GeneratedAt` brut préservé, POA&M préfixés du runId ; bundle produit **validé par le schéma zod et `validateDerivedBundle`** côté backend |
| `npm run build:full -w @defensecompliance/frontend` | OK — 1 141,38 kB (gzip 346,89 kB) |
| Smoke API (port 4100) | health `2.8.0` dégradé (sans base, comme avant) ; `POST /api/audit/import-bundle` sans jeton → 401 ; les 3 jobs 2.7.0 présents au démarrage |
| Identifiants CodeQL revérifiés (codeql.github.com) | `js/http-to-file-access` ✅ 200 (corrige §8.2), `js/file-access-to-http` ✅, `js/sql-injection` ✅, `js/missing-token-validation` ✅ ; `js/ldap-injection` ❌ 404, `js/missing-csrf-middleware` ❌ 404 |

Non exécuté (inchangé, cible requise) : `docker compose up` de la pile
enclave et le bootstrap complet (ni Docker ni PostgreSQL dans cet
environnement — les migrations 006/007/008 restent à appliquer sur la
cible), l'exécution MeraglimFSO sur Windows (`-Mode Audit`) et l'import
live de sa preuve, les intégrations Wazuh/pfSense/AD/WinRM/Velociraptor,
et les classements d'alertes CodeQL #44–#59 côté GitHub (runbook §8.3).
Deux bugs réels du script PowerShell ont été trouvés et corrigés pendant
cette passe grâce au test runtime : collision avec la variable automatique
`$PID` et conversion `List[object]` → `ToArray()` ; plus la préservation du
`GeneratedAt` brut (ConvertFrom-Json convertit les dates ISO en DateTime).


## Addendum 2.9.0 (2026-12-28) — four-eyes, CVE, alerting, backup

Exécuté dans l'environnement de build (Node 22.24.0) :

| Vérification | Résultat |
|---|---|
| `npm run typecheck` (5 workspaces) | **0 erreur** |
| `npm test` (unitaire) | **140 pass / 0 fail** (+22 : politique four-eyes ×7, parseurs OpenVAS/Nuclei ×8, alerting + backup ×7 dont dispatch webhook réel vers serveur HTTP local éphémère avec vérification HMAC sur le corps reçu) |
| `node tools/verify-configs.mjs` | JSON 46 · XML 5 · YAML 10 · binaires 2 |
| `npm audit` | **0 vulnérabilité** (nodemailer 11.x ajouté pour le relais SMTP) |
| `npm run build:api` | OK (dist en 2.9.0) |
| `npm run build:full -w @defensecompliance/frontend` | OK — 1 151,24 kB (gzip 348,92 kB), contient le panneau four-eyes |
| Smoke API (port 4100, copie autonome du backend faute de RAM pour un install complet) | health `2.9.0` dégradé (sans base) ; les 5 nouveaux endpoints POST → **401** sans jeton ; jobs `alerts.attestation-expiry` et `backup.verify` enregistrés ; l'alerte de démarrage « chaîne invalide » est dispatchée (`channel: disabled`, aucun canal configuré) |

Incident d'environnement documenté : à mi-campagne, un install workspaces
complet puis le build vite ont été tués (OOM) — `/tmp` est un tmpfs de
992 Mo saturé par les copies de travail, et un vieux serveur vite de
session consommait ~250 Mo. Après nettoyage du tmpfs et arrêt du serveur
résiduel, le bundle a été reconstruit depuis une copie autonome du
frontend (install + `build:full` hors workspaces, sur disque JuiceFS) et
le smoke API depuis une copie autonome du backend : artefacts identiques
à une construction dans l'arbre, seuls les processus diffèrent.

Non exécuté (inchangé, cible requise) : l'application des migrations
006–009 sur PostgreSQL réel — donc les chemins SQL de bout en bout du
four-eyes (proposition→approbation→clôture), de l'import CVE et du
registre de sauvegarde restent couverts par les tests unitaires/purs et
le smoke 401, pas par une base vivante ; l'envoi SMTP réel (le chemin
webhook est testé localement, le transport SMTP ne l'est pas contre un
serveur) ; le cron pg_dump hôte, la rotation des archives et le test de
restauration ; les intégrations live et les preuves Docker/Windows
déjà listées aux addenda précédents ; les classements CodeQL #44/#45
côté GitHub (runbook §8.3 inchangé).
