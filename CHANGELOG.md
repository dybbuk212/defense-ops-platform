# Journal des modifications

Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) ·
Versionnage sémantique.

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
