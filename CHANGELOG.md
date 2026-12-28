# Journal des modifications

Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) ·
Versionnage sémantique.

## [2.9.1] — 2026-12-28
### Correctif CodeQL : détection Slack/Teams par hostname exact
- `backend/src/services/critical-alerter.service.ts` : `buildWebhookBody` détecte le format via le **hostname parsé** (`webhookHostname()` — égalité stricte `hooks.slack.com` / `webhook.office.com` / `outlook.office.com`, échec de parsing → format générique) au lieu de regex non ancrées sur l’URL complète. Ferme les alertes **#60/#61** (`js/missing-regexp-anchor`) et durcit la détection : un host piégé dans le chemin d’une URL tierce ne déclenche plus le format spécialisé. Aucun changement de contrat (mêmes corps Slack `{text}` / Teams MessageCard, même HMAC sur le corps exact).
- Tests : +1 (hostname exact, URL piégée dans le path) → **141/141** ; typecheck backend à 0. Correctif backend uniquement — le bundle frontend 2.9.0 est inchangé et réutilisé tel quel.

## [2.9.0] — 2026-12-28
### Gouvernance four-eyes, vulnérabilités scanner, alerting sortant et preuve de sauvegarde
- **Séparation des tâches (migration 009)** : proposition d’acceptation de risque POA&M + approbation par un second opérateur (403 `SEPARATION_OF_DUTIES_VIOLATION`, journalisé) ; attestations créées en `pending_approval`, comptées dans la couverture seulement après approbation. Le gate de clôture 2.7.0 refuse désormais toute acceptation de risque solitaire (409 `POAM_PROPOSAL_REQUIRED`) — la clôture par PASS frais reste mono-opérateur (preuve automatisée). Panneau UI « POA&M four-eyes » et boutons d’approbation des attestations sur la page Conformité.
- **Import CVE → POA&M** : `POST /api/audit/vulns/import` (OpenVAS/Greenbone JSON et alias d’export GSA, Nuclei JSONL — CVSS jamais fabriqué quand le scanner n’en fournit pas), déduplication `(scanner, cve_id, host, port)`, POA&M `RA.L2-3.11.2` à identifiants déterministes pour critique/élevé ou CVSS ≥ 7 (RA.L2-3.11.2).
- **Alerting sortant critique** : webhook HMAC-SHA256 sur le corps exact (formats générique/Slack/Teams) + repli SMTP relais interne (nodemailer), registre `outbound_alerts`, canal `disabled` explicite quand rien n’est configuré — jamais de faux « envoyé ». Déclencheurs : rollback d’isolation sur hôte non contenu, attestations expirant sous 30 jours (job quotidien), sauvegarde invérifiable, chaîne d’audit invalide/ancrage en échec.
- **Preuve de sauvegarde** : job quotidien `backup.verify` — SHA-256 en streaming de la dernière archive de `BACKUP_DIR`, contrôle de taille et d’en-tête par format (PGDMP/SQL/gzip/chiffré), pointe de la chaîne d’audit figée dans `backup_verifications`. La création/chiffrement des archives reste un cron hôte, documenté dans `docs/OPERATIONS-GOVERNANCE.md`.
- **Pont POA&M → remédiation** : `POST /api/audit/poam/:id/remediation-plan` valide le flag annoté contre les paramètres réels de MeraglimFSO (parsés à chaud) et construit un aperçu dry-run ; aucune exécution depuis le pont — l’Apply reste l’assistant Deploy (MFA), la clôture exigera le PASS frais ré-importé ou une acceptation four-eyes.
- Tests : +22 (politique four-eyes, parseurs scanner, webhook HTTP local + HMAC, en-têtes et hash de sauvegarde) → **140/140** ; typecheck 5 workspaces à 0 ; `verify:configs` cohérent ; `npm audit` 0.
- Note d’environnement : le bundle mono-fichier a été reconstruit depuis une copie autonome du frontend (le sandbox saturait son tmpfs/RAM pour un install workspaces complet) — artefact identique ; détail dans `docs/VERIFICATION.md` (addendum 2.9.0).

## [2.8.0] — 2026-12-28
### Enclave complète : déploiement, vérification live, dernier CodeQL
- **Pile enclave mono-instance** : `infra/docker/docker-compose.enclave.yml` (PostgreSQL 17, API, UI, Ollama en réseau interne, Suricata + shipper eve HMAC sur l'image dédiée tshark, Velociraptor ; API/UI en loopback uniquement), `tools/bootstrap-enclave.sh` (secrets 32 octets, `.env` chmod 600, migrations + seed avant le premier démarrage, pull du modèle ; identifiants d'intégration laissés vides = non configurés plutôt qu'inventés) et `tools/verify-live-enclave.sh` (santé/chaîne, HMAC Suricata sur JSON canonique, Ollama, OSCAL 1.1.3, readiness CMMC↔DNSSI, bloc Markdown horodaté). **Non exécutés dans l'environnement de build** (ni Docker ni PostgreSQL) — preuves live à produire sur la cible.
- **Import d'audit JSON direct** : nouveau `POST /api/audit/import-bundle` (même transaction et mêmes idempotences que l'import par dossier, garde MFA `audit:write`) ; validation pure `validateDerivedBundle` exportée, normalisation MeraglimFSO `FAIL → FAILED`. Le script `scripts/deploy/Invoke-LiveAuditSmokeTest.ps1` lance MeraglimFSO en mode Audit (processus séparé), convertit le `evidence-<ts>.json` en bundle dérivé et le POSTe à l'API — testé hors Windows (pwsh Linux : parse des 5 scripts .ps1 OK, conversion + validation backend d'un bundle synthétique OK). L'import par dossier (`POST /api/audit/import {dir}`) est inchangé.
- **CodeQL** : `js/http-to-file-access` confirmé (200 sur codeql.github.com, corrige la §8.2) ; exclusions ajoutées pour #47 et #59 dans `codeql-config.yml` ; `js/sql-injection` volontairement **non exclue** (les alertes LDAP #44/#45 se classent dans l'UI, runbook §8.3 de `docs/CODE-SCANNING.md`). Les classements GitHub restent une action du mainteneur.
- **Documents d'assesseur** : `docs/C3PAO-READINESS-SUMMARY.md` (comptabilité honnête des 110 pratiques : technique ∪ organisationnel, restantes explicites) et `docs/DGSSI-HOMOLOGATION-COVER-SHEET.md` (fiche Loi 05-20/DNSSI, correspondance provisoire assumée, équivalence crypto `partial`).
- **README** : compteurs synchronisés (118 tests unitaires, YAML 10, bundle 1 141,38 kB), liens vers les deux documents.
- Tests : suite `audit-import-bundle` (+4) → 118/118 ; typecheck 5 workspaces à 0 ; `verify:configs` cohérent ; smoke API health `2.8.0` (mode dégradé sans base, comme précédemment).

## [2.7.0] — 2026-12-28
### Gouvernance métier en boucle fermée
- **Gate de re-test POA&M** (migration 006) : `Closed` refusé (409 `POAM_RETEST_REQUIRED`, journalisé) sans PASS technique frais postérieur à l'ouverture ou acceptation de risque justifiée ≥ 20 car. ; garde aussi dans le patch générique. Preuve rattachée (`verified_by_assessment_result_id`, `closure_type`, `closed_by`).
- **Décroissance de fraîcheur** : `AUDIT_STALE_DAYS` (défaut 30) — les PASS périmés sortent du score effectif (`GET /api/audit/readiness`) et un job quotidien (`audit.staleness-sweep`) journalise la dérive une fois par contrôle/fenêtre.
- **Attestations pour les pratiques non scriptées** (migration 007) : SHA-256 + référence de coffre + expiration ≤ 365 j, révocation motivée, chaîne d'audit ; panneau React « Attestations & correspondance CMMC ↔ DNSSI » (hash navigateur, zéro upload de fichier). Table `framework_crosswalk` DNSSI — **identifiants provisoires à valider contre le référentiel officiel DGSSI**.
- **Boucle SOC** (migration 008) : job `soc.quarantine-rollback-guard` (60 s) — alerte critique + notification quand un hôte isolé réintègre le réseau alors que son incident est encore ouvert ; job `soc.velociraptor-poller` (30 s) — les collectes en cours sont soldées automatiquement (résumé + SHA-256 sur l'incident).
- **CodeQL** : identifiants vérifiés sur codeql.github.com — `js/ldap-injection` et `js/missing-csrf-middleware` n'existent pas (404) ; suppressions LDAP/CSRF réalignées sur `js/sql-injection` / `js/missing-token-validation`, exclusion de config corrigée (§8.2).
- **Périmètre** : positionnement mono-enclave (mono-tenant) documenté au README — une instance par enclave, pas de SaaS multi-clients.
- Tests : suite `business-governance` (+10) → 114/114.

## [2.6.2] — 2026-12-28
### Restes CodeQL #46, #47, #53–#58
- **Config CodeQL** : `frontend/dist-full/**` (bundle généré `build:full`) + `dist/` explicites dans `paths-ignore` — ferme #53/#54 au prochain scan avancé.
- **LDAP** : suppressions double identifiant (`js/ldap-injection` ligne précédente + `js/sql-injection` trailing) aux sinks `search`/`modify` ; correction de l'erratum 2.6.1 (voir `docs/CODE-SCANNING.md` §8.1).
- **Chemins** : gardes `startsWith` simplifiées en conditions simples au point d'usage (téléchargement, gabarit, génération de rapport) — forme modélisée par les barrières CodeQL, comportement inchangé.
- **Réseau** : suppression motivée aux sinks de `http.ts` (cibles = configuration serveur uniquement).
- Tests inchangés : 104/104. Reste une action GitHub (désactiver le *Default setup* CodeQL) — voir §8.1.

## [2.6.1] — 2026-12-28
### Correctifs CodeQL (alertes #34–#52)
- **ReDoS** (`js/redos`) : `redactPii` à motifs bornés — e-mail `{1,64}@({1,63}\.){1,8}{2,24}`, jeton `{24,256}` ; chemins utilisateur et préservation SHA-256/UUID conservés.
- **Journalisation** (`js/clear-text-logging`) : `server.ts` ne passe plus aucun champ de `cfg` au journal (collecteurs eve/Wazuh).
- **LDAP** (`js/ldap-injection`) : suppressions au bon identifiant (était `js/sql-injection`), `DN_SHAPE` exclut `*`, `(`, `)` non échappés, `cfg` relu par opération.
- **Chemins** (`js/path-injection`) : téléchargement de rapport limité aux extensions `pdf|csv|html|md|json` (`isAllowedReportFilename`) + ouverture directe `fs.promises.open` sans `existsSync` préalable.
- **TOCTOU** (`js/file-system-race`) : `deploy-plan` lit avant `stat` ; collecteur eve en lecture directe avec détection de rotation sur la longueur lue.
- **Réseau** : client HTTP limité aux protocoles `http`/`https` ; alertes CSRF et fichier/réseau documentées comme faux positifs justifiés (`docs/CODE-SCANNING.md` §8, suppression du point d'usage pour `cookieParser`).
- Tests : suite `codeql-261` (+6) → 104/104.

## [2.6.0] — 2026-12-28
### Durcissement audité (patches externes intégrés)
- **Config production** : `AUDIT_HMAC_ENABLED` doit rester actif ; `AI_PROVIDER=cloudflare` refuse les placeholders CF ; `IRIS_API_URL`/`SHUFFLE_WEBHOOK_URL` doivent être internes à l'enclave ; alias court `REQUIRE_FIPS` fusionné avec `REQUIRE_FIPS_CRYPTO` ; hôte `[::1]` reconnu comme interne.
- **Velociraptor** : jeton placeholder rejeté (`isVelociraptorConfigured` → 503, jamais envoyé) ; `flowId` assaini (trim/≤128/sans contrôles) ; nouveau `fetchFlowStatus` lecture seule + endpoints `POST /forensics/result` (callback de fin, résumé redacté + SHA-256) et `POST /forensics/refresh` (polling passerelle).
- **Validation collecte** : `clientId` doit matcher `C.<16 hex>` (422), `hostname` trimé/borné à 255 ; suites CBC ECDHE + alias OpenSSL ajoutées à la liste FIPS (backend + shipper eve).
- **IA** : plus de `cfg` figé au niveau module (relecture à chaque appel) ; triage Ollama en `response_format: json_object` (API `/v1/chat/completions`) ; `redactPii` masque les chemins `C:\Users\…` / `/home/…` sans détruire SHA-256/UUID, et la question stockée en base est la version redactée (titre + messages).
- Tests : suite `audit-hardening-260` (+9) → 98/98.

* **Réponse à l'audit externe v2.5.0** (3 angles morts traités) :
  - **README synchronisé** (§9 « Vérifications reproductibles ») : résultats
    réellement mesurés le 2026-12-28 (Node 22.24.0) — `verify-configs`
    (JSON 46 · XML 5 · YAML 9 · binaires 2), typecheck 5 workspaces à 0
    erreur, **89 tests unitaires**, export mono-fichier 1 131,52 kB
    (gzip 344,03 kB), `npm audit` à 0 — la baseline mainteneur v2.4.0
    (intégration PostgreSQL, parse PowerShell) est conservée mais
    explicitement datée et attribuée, au lieu d'être présentée comme fraîche.
  - **Garde FIPS crypto (SC.L2-3.13.11)** : `REQUIRE_FIPS_CRYPTO=true` en
    production refuse le démarrage si `crypto.getFips() ≠ 1`
    (`--enable-fips` / `OPENSSL_CONF` vers un provider validé requis sur
    l'hôte) ; `/api/health` expose `cryptoFips`/`fipsRequired`. Opt-in et
    testée par injection — défaut `false`, aucun déploiement existant
    n'est cassé ; l'adoption FIPS OS reste un choix d'infrastructure documenté.
  - **Couverture des pratiques explicite (44 contrôles → 110 pratiques)** :
    comptabilité pure `summarizePracticeCoverage` (techniques /
    organisationnelles / restantes, union sans double comptage, IDs
    restants listés) ; le **SSP markdown** porte désormais la déclaration
    chiffrée (§1) et l'annexe des 22 pratiques organisationnelles non
    adressables avec preuve attendue (§7, déjà dans le POA&M) ; le **SSP
    OSCAL** porte `practices-total`, `practices-technical-coverage` et une
    prop `organizational-practice` par pratique (preuve attendue en
    `remarks`) sans toucher aux `control-implementations` du catalogue.
    Le niveau objectif 800-171A reste explicitement du ressort C3PAO —
    aucune correspondance inventée.
* Tests : +5 tests unitaires (FIPS injecté, garde production, couverture,
  props OSCAL ×2) — **89/89** au total.

## [2.5.0] — 2026-12-28

* **Tout le câblage télémétrie/IA/OSCAL en une passe** (runbook :
  `docs/TELEMETRY-INGESTION.md`), invariants inchangés (API source de
  vérité, MFA + justification ≥ 15 car., dry-run par défaut, chaîne
  d'audit HMAC) :
  - **Ingestion télémétrie réseau** (migration `005_telemetry_ingestion`) :
    tables `network_alarms` (eve Suricata + métadonnées tshark, jamais de
    .pcap en base — SHA-256 + référence vault uniquement) et
    `forensic_artifacts`. Classification FIPS des suites TLS (liste
    approuvée 140-2/140-3, alias OpenSSL normalisés) : sévérité 1 ou
    non-FIPS ⇒ escalade (alertes via le pipeline dédupliqué historique ;
    TLS non-FIPS seul ⇒ incident `SC.L2-3.13.11`). Convention corrigée
    pendant l'intégration : `up` n'exécute plus le bloc `-- DOWN`.
  - **Endpoints** : alias capteur `POST /api/traffic/webhooks/suricata`
    (HMAC JSON canonique, avant JWT analyste — le webhook historique
    `/api/webhooks/suricata` et le collecteur eve.json convergent sur le
    même service), flux webShark/Alarmes `GET /api/traffic/alarms`
    (+ `?nonFipsOnly=true`), et collecte Velociraptor
    `POST /api/traffic/forensics/collect` (lecture seule, liste d'artefacts
    fermée, MFA via `incidents:write`, dry-run tant que `DEPLOY_DRY_RUN`
    est actif, `503` explicite sans passerelle configurée — le gRPC
    Velociraptor n'étant pas du HTTP JSON, `VELOCIRAPTOR_API_URL` vise la
    passerelle interne de l'enclave, documenté honnêtement).
  - **Capteur livré** : `infra/suricata/eve-hmac-shipper.py` (tail eve avec
    rotation, filtre alertes/TLS non-FIPS, capture tshark 15 s scopée avec
    SHA-256, signature canonique) + unité systemd durcie + `Dockerfile` +
    profil compose `sensor` (Suricata réseau hôte + shipper, 22 services) ;
    workflow **Shuffle** Suricata → Ollama → API signé
    (`infra/shuffle/…json` + README d'import/recréation).
  - **Adaptateur Ollama unifié** `ollama-adapter.ts`
    (`POST /api/ai/analyze`) : triage/explication/POA&M en JSON strict,
    contexte redacté (chemins, e-mails, comptes, jetons — formes échappées
    JSON incluses, plafond 6000), garde-fous + motifs d'exécution rejetés,
    hachages SHA-256 audités, repli déterministe `local-rules` avec cause.
    Garde production : `OLLAMA_BASE_URL` externe refusé au démarrage.
  - **OSCAL bundle** : `GET /api/reports/oscal?kind=bundle` et
    `POST /api/reports/generate` avec `format=oscal` (SSP+POA&M 1.1.3,
    UUID déterministes conservés, validation oscal-cli documentée).
  - **Frontend Trafic** : carte « Alarmes réseau — conformité TLS (FIPS) »
    branchée sur `GET /api/traffic/alarms` en mode API (explication claire
    en démo) et formulaire de collecte Velociraptor (incident, client,
    artefact, justification, armement explicite — désactivé en démo).
* Tests : +16 tests unitaires (classification FIPS/escalade, parsing eve
  brut, payload Velociraptor, garde OLLAMA interne, bundle OSCAL,
  redaction/garde-fous/repli Ollama contre stub HTTP) — **84/84** au total.

## [2.4.0] — 2026-12-28

* **Câblage données réelles** (mode d'emploi : `docs/WIRING-REAL-DATA.md`) :
  - **Collecteurs « pull »** : tailer incrémental Suricata `eve.json`
    (`SURICATA_EVE_PATH`, rotation gérée, lignes partielles relues) et
    polling des alertes Wazuh dans l'indexer (`WAZUH_ALERTS_POLL_*`),
    planifiés dans l'ordonnanceur existant — mêmes ingestions/déduplication
    que les webhooks, zéro changement capteur requis.
  - **Agrégation SOC** `GET /api/soc/summary` : totaux, alarmes par jour
    (30 j), top alarmes/classifications/MITRE/hôtes/utilisateurs/sources/
    entités/risque POA&M calculés depuis incidents, `traffic_events`,
    agents et POA&M — payload au format des widgets des dashboards.
  - **Synchronisation sortante** à la création d'incident : cas miroir
    **DFIR-IRIS** (`IRIS_API_URL`/`IRIS_API_KEY`) et webhook **Shuffle**
    (`SHUFFLE_WEBHOOK_URL`), best-effort et journalisés dans la chaîne
    (`iris.sync`, `shuffle.webhook`), jamais bloquants.
  - **Frontend (mode API réel)** : les incidents réels alimentent le
    workbench Alarmes (mapping automatique) et `/soc/summary` est exposé
    au contexte SOC ; en démo, le jeu du redesign est conservé tel quel.
* Tests : +6 tests unitaires (parse eve + collecteur incrémental sur
  fichier temporaire, bucketisation/comptage SOC, charge utile IRIS,
  mapping Wazuh) — **68/68** au total.

## [2.3.0] — 2026-12-28

* **Connecteurs de la pile 100 % auto-hébergée** (voir
  `docs/STACK-SELFHOSTED.md`) — l'API Express reste la source de vérité
  (MFA, dry-run, chaîne d'audit HMAC inchangés) :
  - **Webhooks capteurs** `POST /api/webhooks/{suricata,wazuh,velociraptor,openvas}`
    (désactivés par défaut, `WEBHOOKS_ENABLED`) : authentification par
    signature HMAC-SHA256 sur JSON canonique ou secret partagé, montés avant
    le JWT analyste. Suricata `eve.json` et Wazuh créent des incidents
    dédupliqués (24 h même titre+hôte) et alimentent le trafic local ;
    Velociraptor rattache les preuves (SHA-256) à l'incident de l'hôte ;
    OpenVAS ouvre un POA&M par finding **CVSS ≥ 7.0** (id déterministe
    anti-doublon).
  - **IA locale Ollama** (`AI_PROVIDER=ollama`, endpoint compatible OpenAI,
    modèle configurable) en remplacement du worker Cloudflare, avec les
    mêmes garde-fous et le repli automatique sur les règles locales ;
    questions **redactées** (e-mails, comptes, jetons) avant envoi.
    Triage automatique des alertes webhook en JSON strict (contrôle
    NIST SP 800-171A type `SI.L2-3.14.6`, résumé, confinement rédigé) —
    le LLM n'exécute rien, un analyste approuve.
  - **Exports OSCAL C3PAO** (`GET /api/reports/oscal?kind=…`, OSCAL 1.1.3) :
    `ssp.json`, `poam.json`, `assessment-results.json` générés depuis la
    base avec UUID déterministes, boutons de téléchargement sur la page
    Rapports, prêts pour oscal-cli / Compliance Trestle.
  - **Compose profilé** : services `ollama` (profil `ai`, loopback),
    `velociraptor` (`dfir`, gRPC loopback), DFIR-IRIS (`case`), Shuffle
    (`soar`), Greenbone/OpenVAS (`vuln`) ajoutés à
    `infra/docker/docker-compose.yml` — la pile par défaut est inchangée,
    les nouveaux services sont des échafaudages à épingler sur l'amont.
* Tests : +9 tests unitaires (OSCAL déterministe, normalisation eve/Wazuh,
  seuil OpenVAS, redaction PII, auth webhook) — **62/62** au total.

## [2.2.1] — 2026-12-28

* **Même UX/UI redesign pour les pages plateforme** (Conformité, Incidents,
  Agents, Déploiement, Trafic, DNS, OTA, Assistant IA, Rapports) : palette
  `night/steel` alignée sur les tokens `#0d0f12/#15181d/#262c35/#00a3ff`,
  composants partagés restylés dans le langage des panneaux redesign
  (cartes à coins quasi droits avec en-tête séparé, KPI plats, badges
  compacts, boutons/boutons primaires `#0284c7`, entrées et tableaux denses,
  modale assortie), titres de page normalisés (18 px blanc).
* **Options fusionnées par famille** dans la barre d'outils SOC : les liens
  plateforme plats sont regroupés en menus **Conformité** (Posture CMMC,
  Rapports & OSCAL), **Supervision** (Agents Wazuh, Trafic & webShark, DNS
  Unbound), **Réponse** (Incidents, Déploiement DSC) et **Système** (OTA
  signée, Assistant IA), avec surbrillance de la famille et de la page
  courantes. Fil d'Ariane aux libellés courts conservé.
* **Tout est câblé** : le bouton Rafraîchir invalide désormais les requêtes
  React Query (rechargement réel des pages plateforme, pas seulement
  l'animation) ; les actions des pages (isolation, déploiement dry-run,
  déploiement d'agent, génération de rapports, conversation IA…) restent
  celles de l'API et sont refusées explicitement en mode démo.

## [2.2.0] — 2026-12-28

* **Console SOC = redesign « Defense Ops Platform » adopté tel quel**
  (fichiers fournis par l'exploitant, copie conforme dans
  `frontend/src/modules/soc/`) : barre de navigation principale chamfreinée
  (Dashboards / Alarms / Detections / Cases / Searches / Reports), barre
  Live Data + sélecteur de dashboard, filtres croisés (*cross-filters*),
  trois dashboards complets — Security: Analyst Dashboard (LogRhythm),
  Risk Analysis (Enterprise Security) et My SOC – All Detections —
  workbench Alarmes (triage, bulk, escalade), Cases & Investigations,
  Threat Hunt (Searches), Inspector + Case Drawer, dock bas LOGS/TASKS,
  toasts, mode Zen (plein écran) et Export HTML intégré (fenêtre
  d'export du redesign, compatible fichier unique).
* **Intégration sans régression** : le shell du redesign devient le layout
  applicatif (routeur React : onglet ↔ route, `?dash=lr|sp|td`). Tous les
  modules plateforme existants restent accessibles via la barre d'outils
  (Conformité, Incidents, Agents, Déploiement, Trafic/webShark, DNS, OTA,
  Assistant IA) et leurs pages réelles/API sont inchangées ; la posture de
  conformité reste sur `/compliance`. Le badge santé API (version, chaîne
  d'audit HMAC, dry-run) et la déconnexion/mot de passe+MFA sont repris
  dans le menu profil. Cartographie écran → route → connecteur de la pile
  cible : `docs/REDESIGN-SOC-INTEGRATION.md`.
* **CSS** : fusion du CSS du redesign (panels `dop-panel-*`, onglets de
  dock, animations, scrollbars fines) dans `index.css` (Tailwind 3
  conservé — les classes arbitraires du redesign sont compatibles) ;
  palette/polices `dop` ajoutées à `tailwind.config.js`. Dépendance
  `tailwind-merge` ajoutée (utilitaire `cn` du redesign).
* **Correctif démo** : `/agents/summary` est calculé depuis le jeu démo
  `/agents` (compteurs vides corrigés en mode fichier unique / workers.dev).
* L'ancien layout barre latérale + en-tête est supprimé (remplacé par le
  shell SOC) ; le widget `SocDashboard` 2.1.0 reste dans le code mais
  n'est plus monté (remplacé par les dashboards du redesign).

## [2.1.1] — 2026-12-28

* **Export HTML complet en UN fichier** (`npm run build:full`, config
  `vite.export.config.ts` + `vite-plugin-singlefile`) : JS, CSS, logo et
  captures démo inlinés, base `./`, démo forcée. Le fichier
  `dist-full/index.html` s'ouvre en double-clic (`file://`) —
  l'ancien export en dossier ne fonctionnait pas ainsi (chemins absolus
  `/assets/…` et modules ES bloqués sous `file://` : page noire).
  Mécanismes : HashRouter détecté sous `file://`, mode démo automatique
  sous `file://`, repli `demoGet` sur `src/lib/demo-data.ts` (généré
  depuis `public/demo/*.json`) quand `fetch` est bloqué, logo importé en
  asset (data-URI au build export) et favicon data-URI.

## [2.1.0] — 2026-12-28

* **Dashboard Analyst SOC intégré à l'app** (migration de la maquette HTML
  validée) : la page d'accueil devient une grille façon LogRhythm —
  tendances d'alarmes, classification (donut), événements MITRE,
  utilisateurs, hôtes origine/impactés, applications Suricata, sources,
  entités — agrégée côté client depuis les endpoints existants (Incidents,
  Agents, Trafic, POA&M) ; les pages sources restent accessibles (titre de
  widget cliquable). Les pays/GeoIP affichent un état vide explicite en
  attendant les captures. Barre Live Data (pause + refresh, poll 30 s hors
  démo). La posture de conformité est conservée sous la grille.
* **Logo du projet intégré** : plaque logo dans la barre latérale et sur la
  page de connexion, favicon PNG (le bouclier sombre étant illisible sur
  fond noir, il est présenté sur plaque claire).
* **webShark (Wireshark navigateur WASM) intégré à la page Trafic** :
  panneau avec iframe embarquée (`?embed=1`, URL vía `VITE_WEBSHARK_URL`),
  service Docker séparé sous profil `wireshark` (image
  `ghcr.io/qxip/webshark`, dossier `./captures:`) — GPLv2 : exécuté comme
  conteneur indépendant, aucun code tiers vendorié. Voir
  `docs/WIRESHARK-WEBSHARK.md`.

## [2.0.9] — 2026-12-28

* **Connexion sur l'URL workers.dev réparée** : le déploiement Workers Builds
  (2.0.8) réussit, mais l'UI servie en assets seuls affichait « HTTP 405 » à
  la connexion — aucun backend ne répond derrière `/api`. Le frontend
  détecte désormais un hôte `*.workers.dev` et démarre automatiquement en
  mode démo (utilisateur `demo@local`, lecture seule, données `/demo/*.json`) :
  l'URL d'aperçu ouvre directement le tableau de bord, sans formulaire.
  `VITE_DEMO=0` au build force le mode réel ; `VITE_DEMO=1` force la démo
  partout. Le domaine de production (nginx + API) n'est pas concerné.
* **Message d'erreur API explicite** : une réponse non-JSON (HTML du fallback
  SPA, 405…) sur `/api` produit « API injoignable sur /api… » au lieu d'un
  `SyntaxError` ou d'un « HTTP 405 » nu.

## [2.0.8] — 2026-12-28

* **Déploiement Cloudflare racine réparé** : `npx wrangler deploy` à la racine
  échouait (« application detection logic … root of a workspace »). Un
  `wrangler.toml` racine déclare désormais le worker `defense-ops-platform`
  en assets statiques (`frontend/dist`, fallback SPA) : la commande de
  déploiement par défaut des Workers Builds fonctionne sans réglage. Le
  backend Express reste hors Workers (Docker/nginx) ; les trois workers edge
  gardent leur `wrangler.toml` et se déploient depuis leur dossier ou via
  `npm run deploy:ai|wazuh|ota` à la racine.
* **Suppressions CodeQL rendues effectives** : les commentaires `codeql[...]`
  portaient une justification après le crochet (forme ignorée par CodeQL
  récent) et la suite `security-extended` ne charge pas la requête
  d'alerte-suppression. Les tags sont désormais nus (justification en
  commentaire séparé au-dessus), posés sur la ligne du sink et celle qui
  précède (point d'appel `client.modify` corrigé pour l'alerte #25), et le
  workflow avancé charge `codeql/javascript-queries:AlertSuppression.ql`
  via `packs:`. Reste le clic GitHub : désactiver le **Default setup** pour
  que l'analyse avancée — et son exclusion CSRF (#34) — soit appliquée.

## [2.0.7] — 2026-12-28

Réparation après merge des bumps majeurs Dependabot (#15) sur `main` :

* **Majeures Dependabot annulées (retour aux versions vérifiées)** : le merge
  avait fait passer `express` 4→5, `helmet` 7→9, `ldapjs` 2→3, `bcryptjs`
  2→3, `dotenv` 16→18, `pdfkit`, `react` 18→19, `recharts` 2→3,
  `lucide-react`, `@types/react` 18→19 — avec échecs de typecheck backend
  (`req.query` en `string | string[]` sous Express 5) et frontend
  (namespace `JSX` introuvable, formatters Recharts v3). Les plages de
  `package.json` reviennent aux majeures testées (Express 4.22, React 18.3,
  Recharts 2.15…) et le lockfile est régénéré sur cette base. Une migration
  majeure reste possible, mais comme chantier séparé — pas en correctif CI.
  Le seul point de code qui cassait sous les types Express 5 est aussi
  corrigé à la source : `middleware/audit.ts` normalise `req.params['id']`
  (`string | string[]` → `string | null`) avant de le ranger dans le champ
  `target` de la chaîne d'audit — le build Cloudflare racine passe.
* **`permissions: contents: read`** ajouté aux 4 workflows qui ne l'avaient
  pas (`backend-ci`, `frontend-ci`, `security-scan`, `workers-ci`) : ferme
  les alertes CodeQL « Workflow does not contain permissions » (#35–#40)
  produites par le scan Actions. Le job deploy workers n'a besoin que de
  `contents: read` (checkout) + secrets d'environnement.
* Reste côté GitHub (inchangé) : désactiver le **Default setup** CodeQL —
  l'analyse avancée est rejetée tant qu'il est actif, et c'est lui qui
  produit encore les alertes JS #3/#25/#27/#29/#32/#34 sans tenir compte ni
  de la config ni des suppressions en code.

## [2.0.6] — 2026-12-28

Correctifs CI constatés sur le push 2.0.5 (7 checks verts, 3 en échec) :

* **Backend CI** : le dernier step échouissait sur le grep `change-me`, qui
  attrapait les *détecteurs* légitimes (`/change-me/.test(...)` dans
  `dns.service.ts` / `pfsense.client.ts`). Le grep ne vise plus que les
  valeurs par défaut placeholder (`default('change-me…`) hors `config/index.ts`.
* **Workers CI — deploy** : `wrangler deploy` automatique échouait (secrets
  Cloudflare et IDs KV/R2 pas encore provisionnés) et annulait les autres
  workers. Le job deploy est désormais **manuel uniquement**
  (`workflow_dispatch` sur `main`) ; le typecheck reste sur push/PR.
* **CodeQL** : suppressions reportées en forme canonique — commentaire
  `codeql[...]` **seul sur sa ligne, juste au-dessus** du sink (les
  commentaires en fin de ligne sont silencieusement ignorés ; l'alerte LDAP
  `modify` porte sur la ligne de l'argument `dn`, suppression placée entre
  `client.modify(` et `dn,`). Actions `codeql-action` v3 → **v4**.
  Reste l'action GitHub : désactiver le Default setup (l'analyse avancée est
  rejetée tant qu'il est actif) — voir `docs/CLOUDFLARE-COMMANDS.md` §GitHub
  et `docs/CODE-SCANNING.md`.
* **Cloudflare** : `docs/CLOUDFLARE-COMMANDS.md` — commandes exactes
  (login, KV, R2, secrets par worker, déploiements, health checks) et
  variables à coller (backend `.env`, secrets GitHub).

## [2.0.5] — 2026-12-28

Nettoyage sécurité et build : les 28 alertes Dependabot et les alertes CodeQL
encore ouvertes en 2.0.4 tenaient à deux causes racines d'infrastructure, pas
au code métier. Détail complet dans `docs/CODE-SCANNING.md`.

### Corrigé

* **Lockfile racine zombie supprimé.** Le `package-lock.json` racine décrivait
  un arbre workspaces disparu du `package.json` (`vite@5.4.21`,
  `react-router@6.30.6`, `wrangler@3.65.1`, `undici@5.29.0`, `esbuild@0.17.19`,
  `launch-editor`, `@fastify/busboy`…) : c'est lui que lisaient Dependabot et
  Cloudflare Workers Builds. Le dépôt est maintenant un monorepo
  **npm workspaces** (`backend`, `frontend`, `cloudflare/workers/*`) avec **un
  seul lockfile** à la racine, régénéré : `vite@6.4.6`, `react-router@7.18.8`,
  `wrangler@4.177.0`, `undici@8.13.1`, `esbuild@0.25.12/0.28.2`, ni
  `launch-editor` ni `@fastify/busboy`. `npm audit` : **0** sur tout l'arbre.
  Les cinq lockfiles par sous-dossier sont supprimés ; les plages de versions
  passent en `^` pour laisser Dependabot proposer les correctifs.
* **Build Cloudflare réparé à la racine.** `npm ci` (étape automatique des
  Workers Builds) installe désormais tout l'arbre via les workspaces, donc
  `npm run build` trouve `tsc` et `vite`. Vérifié en Node 22.24 : `npm ci`
  propre + `npm run build` + typecheck complet. Voir
  `docs/CLOUDFLARE-BUILDS.md` pour les réglages exacts par Worker.
* **`.github/` restauré à la racine.** Workflows CI/CodeQL, `dependabot.yml`
  et `codeql/codeql-config.yml` vivaient sous `infra/github/`, jamais lus par
  GitHub : le scan actif était le Default setup, sans notre configuration.
  Ils sont déplacés sous `.github/` (contenu adapté aux workspaces, Node 22).
  Reste à désactiver le Default setup dans les paramètres du dépôt.
* **Limiteur de débit reconnu par CodeQL.** Le limiteur maison est remplacé,
  dans chaque routeur, par `express-rate-limit` invoqué directement (mêmes
  budgets, même corps 429). Test ajouté (`tests/unit/rate-limit.test.ts`) :
  **53 tests unitaires**.
* **Journal de démarrage sans objet de configuration** (`server.ts`) : port lu
  sur `server.address()`, aucun champ `cfg` journalisé.
* **Gardes au point d'usage** sur les sinks signalés : base LDAP vérifiée
  contre `DN_SHAPE` dans `search()` et DN revérifié avant `client.modify` ;
  garde `startsWith(racine + sep)` avant chaque lecture/écriture de rapport
  et d'import. Commentaires `codeql[...]` nommant les sanitiseurs maison.
* **Serveur de dev Vite cantonné à `127.0.0.1`** (scripts sans `--host`,
  `fs.strict` + `deny` explicite) : fini le serveur exposé au réseau.
* **Docker** : images Node 22, contextes de build à la racine du dépôt
  (`npm ci -w …` sur manifests seuls, vérifié), `docker-compose.yml` aligné.
* Node unifié **22.19+** partout (`.nvmrc`, `engines`, CI, Docker) ;
  TypeScript **5.9.3** unique ; version unique **2.0.5**.

### Non vérifié ici

Fermeture effective des alertes dans l'onglet *Security* de GitHub (après
push + passage Dependabot/CodeQL), tests d'intégration (PostgreSQL requis,
couverts par la CI), déploiements Cloudflare/Docker réels.

## [2.0.4] — 2026-12-25

Intégration du script v4.3-DEFENSE dans l'interface : assistant de déploiement
adossé au bloc `param()` réel du script, et revue documentée d'une proposition
d'intégration externe.

### Ajouté

* **`POST /api/deploy/plan`** (`backend/src/modules/deploy/deploy-plan.service.ts`) :
  construit la ligne de commande exacte du script v4.3, vérifie **chaque drapeau**
  contre le bloc `param()` lu à l'exécution (noms, types, `ValidateSet`, alias) et
  renvoie `422` avec les motifs quand le plan n'est pas exécutable.
* **Page `/deploy`** (`frontend/src/modules/deploy/DeployPage.tsx`) : cible,
  profil (liste issue de l'API), options v4.3, plan affiché avec ses
  avertissements, puis résultats **réels** de `POST /api/deploy/execute`.
* **`docs/DEPLOY-WIZARD.md`** et **`docs/REVUE-INTEGRATION-v4.3.md`** : fonctionnement,
  limites, et revue de la proposition externe avec la sortie des vérifications.
* **Captures** `docs/screenshots/deploy-plan.png` et `deploy-result.png`.
* Tests : `tests/unit/deploy-plan.test.ts` (12 tests). **40 → 52** unitaires.

### Corrigé (défauts trouvés dans ce dépôt)

* Le profil `DefenseStandard` appelait le script avec `-OutputDirectory` et
  `-NonInteractive`, **inexistants** : la commande aurait échoué sur le poste.
  Remplacés par `-OutputRoot` (et suppression de `-NonInteractive`).
* Le guide du script documentait **six paramètres inexistants** (`-OutputDirectory`,
  `-NonInteractive`, `-FipsMode`, `-Strict`, `-WazuhForward`, profil
  `ServerHardened`). Réécrit d'après le bloc `param()` réel, avec les options
  v4.3 qui manquaient.
* Le guide affirmait que `-Mode Apply` exige `-Force` et qu'il s'arrête en code 2
  sans lui : **faux**. `-Force` ne sert qu'à contourner le refus Defender (AV
  tiers) et le refus d'isolation quand le bastion ne répond pas. Corrigé.
* `AUDIT_v4.3-DEFENSE_revue.md` citait une commande d'exécution inexistante
  (`-Mode Audit -NonInteractive`) : remplacée par la commande réelle.
* Le commentaire du client WinRM affirmait que `winrm-client` n'existe pas sur
  npm ; le paquet existe (`0.0.12`). Justification réécrite sur le vrai motif.
* `ApiError` porte désormais le corps complet de la réponse : un `422` de plan
  est un résultat exploitable, pas une simple erreur.
* `requireSameOrigin` journalise l'origine refusée et son message indique
  `CORS_ORIGINS` — un 403 sans piste coûtait du diagnostic.

### Refusé (et documenté)

Le moteur d'exécution proposé (`execSync` avec le mot de passe en argument,
`ConvertTo-SecureString` interpolé), le journal d'exécution simulé, les tuiles
« 12/65 endpoints FIPS », le `SSP-v4.3.md` coché « Implemented » et le
`POAM-v4.3-template.csv` avec échéances et responsables inventés. Preuves dans
`docs/REVUE-INTEGRATION-v4.3.md`.

## [2.0.3] — 2026-12-25

Passe « zéro alerte » : traitement des 25 alertes CodeQL et 28 alertes Dependabot
ouvertes sur `main`, et remplacement de la maquette Zabbix fournie par une console
alimentée par la base.

### Ajouté

* **Module `dashboard`** (`GET /api/dashboard/summary`) : agrégats en lecture seule
  (provenance de l'exécution, conformité, familles, 110 pratiques avec
  répartition par domaine, contrôles par phase, POA&M, parc Wazuh, chaîne
  d'audit, incidents, OTA, DNS, preuves). Le module recompose des valeurs déjà
  dérivées par les autres modules et transmet ses `caveats` à l'interface.
* **Console d'exploitation** `frontend/public/ops-console.html` : page statique
  sans dépendance externe (SVG généré localement), connexion réelle
  (`/api/auth/login`), jeton en `sessionStorage`, rafraîchissement 30 s, et
  repli explicite sur un instantané figé **annoncé comme tel** quand l'API est
  injoignable. Voir `docs/OPS-CONSOLE.md`.
* **Anti-CSRF** : `requireSameOrigin` refuse en `403 CSRF_ORIGIN` toute méthode
  mutante dont l'`Origin` est inconnu (ou `null`), avant lecture du corps.
* **`assertSafeToken()` / `isSafeToken()` / `assertSafeDn()`** dans
  `services/paths.ts` et `services/ldap.service.ts` : le nom de fichier et le DN
  sont vérifiés **au point d'usage**, plus seulement par le schéma de la route.
* **`docs/CODE-SCANNING.md`** : correspondance alerte → correction → test, et
  ce qui reste volontairement non corrigé avec son motif.
* **CI CodeQL** : `infra/github/workflows/codeql.yml` (langage
  `javascript-typescript`, `build-mode: none`, `security-extended`) et
  `infra/github/codeql/codeql-config.yml` (une seule exclusion, motivée).
* Tests : `tests/unit/guards.test.ts` (7 tests) et 2 tests d'intégration
  (console, refus CSRF). **33 → 40** unitaires, **9 → 11** intégration.

### Corrigé

* **`safeUnbind()` du service LDAP s'appelait elle-même** : la récursion infinie
  était absorbée par le `catch`, la connexion n'était donc jamais fermée. Fuite
  de descripteurs à chaque appel AD ; corrigé par `client.unbind()`.
* **Validation LDAP déplacée au point d'étranglement** : `search()` refuse tout
  filtre qui n'est pas un fragment équilibré, quel que soit l'appelant (deux
  alertes `js/*-injection`).
* **CORS** : une origine inconnue renvoyait un `500` (erreur jetée dans le
  callback `origin`) ; elle n'obtient plus d'en-têtes CORS et le refus explicite
  est un `403`.
* **Limiteur de débit cloisonné** : chaque limiteur porte un `name` et son
  compteur (`name:ip`). Auparavant, le quota « 10 connexions / 15 min » et le
  quota global partageaient le même seau par IP. Purge des seaux inactifs
  au-delà de 10 000 entrées.
* **Budget par routeur** : `ad` 60/min, `agents` 120, `ai` 60, `audit` 120,
  `dashboard` 120, `deploy` 30, `dns` 60, `incidents` 120, `ota` 60, `reports` 30,
  `traffic` 120, `auth` 60 (+ `login` 10/15 min).
* **Journalisation de démarrage** : plus aucun champ de configuration dans le
  journal, seulement des scalaires (`env`, `dryRun`, nombre d'origines CORS).
* **Chemins d'export de rapports** : jeton vérifié + confinement
  `resolveInsideRoot` sur le dossier **et** sur le fichier ; idem pour la lecture
  du gabarit Markdown et des fichiers du bundle importé.

### Non retenu (et pourquoi)

* La maquette Zabbix fournie n'a **pas** été intégrée telle quelle : séries
  aléatoires, incidents `INC-001…` inventés, score « 87,2 % » et donut de
  110 pratiques sans source, métriques (températures, ventilateurs, coût LLM)
  qui n'existent pas dans ce produit. Ses métriques ont été remplacées par les
  données réellement importées ; les panneaux sans source ont été supprimés.
* Le guide de câblage associé (routes `/contain`, `/verify`, `winrm-client`,
  `z.string().ip()` sous zod 4, migration `audit_records`) reste refusé : les
  réfutations sont en Annexe A de `docs/SECURITE-DEPENDANCES.md`.

## [2.0.2] — 2026-12-25

Deuxième passe de revue d'un patch externe, et deux ajouts fonctionnels réels.

### Ajouté

* **Section « pratiques non adressables »** dans le rapport POA&M : 22 pratiques
  CMMC (AT, IR, MA, PS, PE, RA, CA) listées avec la preuve attendue, mais
  **sans propriétaire ni échéance** — ces colonnes restent `____` à remplir par
  l'organisation. Source unique : `scripts/meraglim/config/practices-non-adressables.json`.
  L'export CSV du POA&M gagne une colonne `source` (`technique` | `organisationnel`).
* **`docs/SECRETS.md`** : où vit chaque secret selon l'exécution qui l'utilise,
  rotation, et les deux pièges de format (clé OpenSSH ≠ SPKI/PKCS#8 pour
  WebCrypto ; `echo | wrangler secret put` qui fuit dans les logs).
* `tests/unit/poam.test.ts` (5 tests) : la section existe, les familles sont
  couvertes, aucun champ propriétaire/échéance n'est inventé, le gabarit ne
  laisse aucune variable non résolue.

### Modifié

* **Contrainte Node explicite** : `wrangler >= 4.87` exige Node ≥ 22. `workers-ci.yml`
  passe en Node 22, backend/frontend restent en Node 20 (vérifiés sur 20.20.2,
  workers vérifiés sur 22.19.0). Documenté dans `package.json` (`enginesNote`),
  README et `DEPLOYMENT.md`.
* Tests unitaires : **28 → 33**.

### Corrigé (revue du patch externe)

Voir [docs/SECURITE-DEPENDANCES.md](docs/SECURITE-DEPENDANCES.md) §2. Rien n'a été
appliqué depuis ce patch : ses versions proposées sont encore vulnérables
(`vite 6.4.3` dans la plage `<=6.4.5`, `wrangler 3.114.17`, `undici 6.21.0`,
`esbuild 0.24.0`), son SQL POA&M vise des tables inexistantes (`audit_records`),
et son script de signature produit des clés OpenSSH que le worker ne peut pas
importer.

## [2.0.1] — 2026-12-25

Correctifs de sécurité après une passe `npm audit` réelle et la revue d'un
patch externe non vérifié (voir [docs/SECURITE-DEPENDANCES.md](docs/SECURITE-DEPENDANCES.md)).

### Corrigé — vulnérabilités réelles dans le code

* **Lecture arbitraire de fichiers** : `GET /api/reports/download?path=…`
  acceptait un chemin absolu existant (`/etc/passwd`). Le téléchargement est
  désormais confiné à `REPORTS_DIR` (`resolveInsideRoot`).
* **Traversée de chemin à l'import** : `POST /api/audit/import` lisait
  `${dir}/controls.json` avec `dir` fourni par le client. Racine unique
  `AUDIT_IMPORT_ROOT` + confinement.
* **Échappement LDAP** : ajout de `escapeLdapFilterValue()` (RFC 4515, barre
  oblique inverse échappée en premier) et `assertSafeFilterFragment()`.

### Modifié — dépendances

* `express` 4.19.2 → **4.22.3** (body-parser 1.20.9, path-to-regexp 0.1.13,
  cookie 0.7.2, send 0.19.2, serve-static 1.16.3, qs 6.16.3).
* `zod` 3.23.8 → **4.6.7** (montée majeure, 0 erreur de compilation).
* `cookie-parser` 1.4.6 → **1.4.7**, `tsx` 4.19.2 → **4.23.16**.
* `vite` 5.3.5 → **6.4.6** (avis critique), `postcss` 8.4.40 → **8.5.35**,
  `react-router-dom` 6.25.1 → **7.18.8** (montée majeure), `@vitejs/plugin-react`
  → **4.7.0**.
* `wrangler` 3.65.1 → **4.177.0**, `@cloudflare/workers-types` → 4.20260702.1,
  `typescript` → 5.9.3 dans les 3 workers.
* `npm audit` : **0 avis** sur backend, frontend et les 3 workers (11 / 6 / 6
  avant).

### Modifié — outillage

* Racine : plus de `workspaces` npm (l'installation par `--prefix` évite les
  arbres hoistés incohérents) ; scripts `audit:all`, `verify:configs`.
* `security-scan.yml` : audit des workers en matrice, audit des dépendances de
  production, vérification de reproductibilité du lockfile.
* Ajout de `infra/github/dependabot.yml` (à copier vers `.github/dependabot.yml`
  pour être actif).

### Ajouté — tests

* `tests/unit/paths.test.ts` : 7 cas de confinement (dont le piège du préfixe
  de chaîne et l'octet NUL) + 2 cas d'échappement LDAP.
* `tests/integration/api.test.ts` : refus de 6 chemins de téléchargement et de
  3 répertoires d'import hors racine.
* Total : **28 tests unitaires, 9 tests d'intégration** (contre 19 et 7).

## [2.0.0] — 2026-12-25

Extension majeure : passage d'une application locale (v1.0.0) à une plateforme
complète, avec API, base, périphérie Cloudflare et infrastructure.

### Ajouté

* **Backend** (Node 20 / Express / TypeScript strict) : 10 modules
  (`audit`, `ad`, `agents`, `deploy`, `incidents`, `ai`, `traffic`, `ota`,
  `dns`, `reports`), 4 migrations, 2 jeux de seeds, 433 lignes de SQL de schéma.
* **Chaîne d'audit** append-only : HMAC-SHA256 chaîné + trigger PostgreSQL
  interdisant `UPDATE`/`DELETE`.
* **Authentification** : JWT court, refresh haché en base, MFA TOTP
  (implémentation RFC 4226/6238 sans dépendance), RBAC 4 rôles + exigence MFA
  sur les actions sensibles.
* **Frontend** React 18 + Vite + Tailwind : 9 modules d'écran, mode
  démonstration lecture seule.
* **Cloudflare** : 3 workers (`ai-gateway`, `wazuh-proxy`, `ota-distributor`),
  2 migrations D1, 3 politiques Access.
* **Infrastructure** : 4 workflows GitHub Actions, pile Docker, modules
  Terraform (sans apply), configuration pfSense.
* **Scripts** : 3 scripts PowerShell de déploiement (`PARSE OK`), configurations
  Sysmon minimale et haute fidélité, gabarit `ossec.conf`, 2 décodeurs Wazuh.
* **Binaires officiels** : Sysmon 15.x et agent Wazuh 4.7.3, empreintes
  SHA-256 épinglées et vérifiées par la CI.
* **Documentation** : architecture, déploiement, SSP, POA&M, guide C3PAO,
  3 runbooks, 3 diagrammes.

### Vérifié dans cet environnement

* `tsc --noEmit` : 0 erreur (backend, frontend, 3 workers).
* Tests unitaires : 19/19. Tests d'intégration sur PostgreSQL 17.12 : 7/7.
* Migrations + seeds exécutés sur une base réelle : 44 contrôles, 110 pratiques,
  34 POA&M, 3 agents, 2 incidents.
* API exercée de bout en bout : login MFA, incident + transitions contraintes,
  playbook dry-run, isolation dry-run, 12 rapports (3 types × 4 formats),
  publication OTA signée, chaîne d'audit valide (66 entrées au moment du test).
* `vite build` : succès (636 Ko, 186 Ko gzip).
* PowerShell : 4 fichiers `PARSE OK` (dont le script de 22 253 jetons).

### Non vérifié (assumé)

* `docker compose up` — Docker absent de l'environnement de construction.
* `terraform apply`, `wrangler deploy` — aucun compte cible.
* Appels réels Wazuh / pfSense / AD / WinRM — aucun équipement joignable.
* Installation réelle sur un poste Windows — seuls le parse et les empreintes
  sont vérifiés.

## [1.0.0] — 2026-12-25

* Application locale zéro dépendance : import d'artefacts, plan d'exécution,
  audit, interface web, 11 tests, rapport HTML.
