# Fiche de synthèse — Homologation de sécurité SSI (Loi 05-20 & DNSSI)

> **Nature du document** : fiche de synthèse destinée au dossier
> d'homologation de l'organisme. Elle décrit les mesures techniques et les
> preuves produites par la plateforme ; elle ne vaut ni homologation ni
> agrément — ceux-ci relèvent de la DGSSI et de l'autorité des systèmes
> d'information de l'organisme.
> **Correspondance DNSSI provisoire** : les identifiants « DNSSI-CH… » de la
> matrice ci-dessous proviennent d'un seed de correspondance (revue externe,
> migration 007), **non vérifiés contre le référentiel officiel DGSSI**.
> À valider avant dépôt (voir §4).

| Champ | Valeur |
|---|---|
| Système d'information | Appliance souveraine DefenseCompliance **v2.8.0** |
| Organisme / enclave | _à compléter_ (`REPORT_ORG_NAME`, périmètre CUI/DGSSI concerné) |
| Référentiels invoqués | Loi n° 05-20 relative à la cybersécurité et ses textes d'application ; Directive Nationale de la Sécurité des Systèmes d'Information (DNSSI) — Direction Générale de la Sécurité des Systèmes d'Information (DGSSI) |
| Architecture | Appliance mono-enclave auto-hébergée : une instance = une enclave, secrets et base propres à chaque entité déployée |
| Révision / date | _à compléter_ |

---

## 1. Périmètre d'homologation & souveraineté des données

* **Hébergement** : la pile (PostgreSQL 17, API Express, frontend, Ollama,
  Suricata + shipper, Velociraptor) s'exécute sur l'infrastructure de
  l'organisme — site ou centre de données dont la qualification relève de
  l'organisme (la plateforme ne qualifie pas son hébergeur, voir §4).
  Le manager Wazuh, pfSense et l'AD sont des composants existants de
  l'organisme, intégrés par API/webhooks ; ils ne sont pas livrés par la pile.
* **Zéro dépendance cloud en mode souverain** : `AI_PROVIDER=ollama` avec URL
  interne vérifiée au démarrage — aucune donnée d'audit ni contexte n'est
  transmis à un service externe (les workers Cloudflare du dépôt ne sont pas
  déployés dans ce mode).
* **Cloisonnement mono-enclave** : chaque instance déployée dispose de sa
  propre base PostgreSQL et de ses propres secrets (`AUDIT_HMAC_KEY`,
  `JWT_SECRET`, `WEBHOOK_SECRET`, clé de signature OTA Ed25519). Il n'y a ni
  `tenant_id` ni mutualisation entre entités.
* **Données de preuve** : les documents (politiques, registres, captures
  `.pcap`) restent dans le coffre de l'enclave ; la base ne stocke que leurs
  empreintes SHA-256 et une référence de stockage opaque.

## 2. Matrice de correspondance DNSSI ↔ mesures (indicative, provisoire)

| Chapitre DNSSI (provisoire) | Exigence | Mesures dans DefenseCompliance | Preuves auditables |
|---|---|---|---|
| CH04 — Ressources humaines (4.1 / 4.2) | Habilitation, confidentialité, sensibilisation continue | Attestations SHA-256 des registres de sensibilisation et d'habilitation, révision ≤ 365 j (AT.L2-3.2.x, PS.L2-3.9.x) | Registre `practice_attestations`, empreintes des procès-verbaux |
| CH05 — Contrôle d'accès (5.1 / 5.3) | Gestion stricte des droits, MFA | RBAC (admin/operator/auditor/viewer), MFA TOTP exigé sur les écritures sensibles (403 `MFA_REQUIRED`), détection des comptes AD dormants | Journaux d'authentification MFA, rapport AD (`staleAccounts`) |
| CH06 — Cryptographie (6.1) | Confidentialité et intégrité des données sensibles | TLS 1.2/1.3 contrôlé par Suricata (suites non-FIPS escaladées), signatures Ed25519 des paquets OTA, chaîne d'audit HMAC-SHA256, état FIPS de l'hôte vérifié au démarrage. **Équivalence `partial`** : CMVP ≠ agrément DGSSI (voir §4) | `network_alarms.fips_compliant`, manifestes OTA signés, `/api/health` |
| CH07 — Sécurité physique (7.1) | Protection des locaux et accès physiques | Attestations de sécurité physique (registres d'accès) avec SHA-256 et échéancier annuel (PE.L2-3.10.x) | Attestations horodatées, revue signée par le responsable |
| CH08 — Exploitation & supports (8.3) | Effacement sécurisé, destruction contrôlée | Attestation des certificats de destruction/effacement (MP.L2-3.8.3) ; coffre local pour les `.pcap` (seul le SHA-256 est en base) | Certificats de destruction SHA-256, empreintes du coffre |
| CH09 — Durcissement & journalisation (9.1 / 9.4) | Configuration sécurisée, traçabilité infalsifiable | Durcissement Windows MeraglimFSO 4.3.0-DEFENSE (44 contrôles, rapports datés et hachés), journal d'audit chaîné HMAC-SHA256 append-only, ancrage périodique (6 h) | Export `auditChain.valid = true`, rapports d'audit du poste |
| CH11 — Gestion des incidents (11.1) | Détection, qualification, confinement, notification (maCERT/DGSSI) | Cycle de vie contraint des incidents, collecte forensique Velociraptor (MFA + justification), confinement pfSense réversible avec rollback automatique programmé et alerte de non-retour | Chronologie d'incident complète, preuves forensiques SHA-256 |

Lecture machine : `GET /api/audit/readiness` (couverture attestée + fraîcheur
des preuves) et `GET /api/audit/crosswalk` (correspondances seedées).
Le gate POA&M refuse toute clôture sans contre-vérification technique fraîche
(409 `POAM_RETEST_REQUIRED`) et les preuves techniques vieillissent après
30 jours (`AUDIT_STALE_DAYS`, sweep quotidien journalisé).

## 3. Dossier de preuves remis à la commission

1. **Cartographie croisée** : export `GET /api/audit/crosswalk` + readiness
   (`GET /api/audit/readiness`) — identifiants provisoires (§4).
2. **Plan d'action (POA&M)** : rapports générés (`POST /api/reports/generate`,
   types `ssp`/`poam`/`executive`, formats PDF/MD/HTML/CSV) et bundle OSCAL
   (`GET /api/reports/oscal?kind=bundle`), gate de clôture et décroissance
   30 jours inclus.
3. **Preuve d'intégrité** : vérification complète de la chaîne `audit_log`
   (HMAC-SHA256, `GET /api/audit/chain`) et empreintes SHA-256 des binaires
   tiers déployés (Sysmon, agent Wazuh) via `tools/verify-configs.mjs`.
4. **Procès-verbal de tests** : `docs/VERIFICATION.md` (tests unitaires 118/118
   au 2.8.0 dans l'environnement de build) + campagne live de l'enclave cible
   (`tools/verify-live-enclave.sh`, smoke test Windows
   `scripts/deploy/Invoke-LiveAuditSmokeTest.ps1`) — à produire sur l'infrastructure visée.

## 4. Réserves réglementaires explicites (transparence d'homologation)

* **Moyens de cryptologie (Loi 05-20 et textes d'application)** : la plateforme
  vérifie l'emploi de suites robustes (AES-GCM, SHA-256/384, Ed25519) et le
  mode FIPS du système hôte. Pour un organisme d'importance vitale (OIV) ou une
  entité de défense, l'emploi de moyens de cryptologie spécifiques reste soumis
  au régime de déclaration préalable ou d'autorisation/agrément auprès de la
  DGSSI, selon la réglementation en vigueur (version consolidée à confirmer
  par le conseil juridique de l'organisme).
* **Distinction CMVP / agrément DGSSI** : la correspondance cryptographique
  (SC.L2-3.13.11 ↔ CH06) est classée `partial` dans le seed : un module validé
  FIPS/CMVP ne vaut pas agrément DGSSI, et inversement.
* **Qualification hébergeur cloud** : si la plateforme est opérée en service
  hébergé plutôt qu'installée chez l'organisme, l'infrastructure d'hébergement
  doit détenir la qualification DGSSI de prestataire de services cloud adaptée
  au niveau de sensibilité des données.
* **Identifiants DNSSI provisoires** : la matrice du §2 est indicative (revue
  externe). Elle doit être réconciliée avec le référentiel officiel DGSSI en
  vigueur avant tout dépôt ; la plateforme signale ce statut dans l'API
  (`readiness.dnssi.caveat`).
