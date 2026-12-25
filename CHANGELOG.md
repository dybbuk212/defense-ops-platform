# Journal des modifications

Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) ·
Versionnage sémantique.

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
