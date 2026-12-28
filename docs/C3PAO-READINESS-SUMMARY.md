# CMMC 2.0 Level 2 — C3PAO Assessor Readiness Summary

> **Nature du document** : synthèse de préparation à l'évaluation, pas une
> attestation de conformité. Seul un C3PAO accrédité évalue les 110 pratiques
> de NIST SP 800-171 Rev 2 au niveau des objectifs de NIST SP 800-171A.
> Version du produit décrite : **2.8.0** (2026-12-28).
> Guide d'entretien associé : [C3PAO-AUDIT-GUIDE.md](C3PAO-AUDIT-GUIDE.md) ·
> modèle de SSP : [SSP.md](SSP.md) · journal de preuves : [VERIFICATION.md](VERIFICATION.md).

Système : **DefenseCompliance — appliance mono-enclave CUI** (une instance par enclave)
Baseline : NIST SP 800-171 Rev 2 / CMMC 2.0 niveau 2 (110 pratiques)
Modèle : enclave auto-hébergée, base et secrets propres à chaque déploiement (voir §1)

---

## 1. Frontière d'autorisation & posture de démarrage

L'appliance est déployée **dans** la frontière CUI de l'organisation qui la
permet ; elle n'est pas un SaaS multi-clients :

* une pile = une enclave (`REPORT_ORG_NAME`), un PostgreSQL, des secrets
  propres (`JWT_SECRET`, `AUDIT_HMAC_KEY`, `WEBHOOK_SECRET` — générés par
  `tools/bootstrap-enclave.sh`, `.env` en chmod 600) ;
* en mode enclave, l'IA est locale (`AI_PROVIDER=ollama`, URL interne au
  réseau Docker) : aucun contexte n'est envoyé à un endpoint public — la
  garde de production refuse le démarrage sinon ;
* démarrage *fail-closed* en production (`assertProductionSafety()`) :
  secrets de démonstration encore présents, chaîne d'audit HMAC désactivée,
  ou `REQUIRE_FIPS_CRYPTO=true` sans provider FIPS actif ⇒ refus de démarrer ;
* les capteurs (Suricata/Wazuh/Velociraptor/OpenVAS) sont en **ingestion
  seule** : leurs webhooks créent des incidents/POA&M, jamais d'action
  d'infrastructure. Le modèle IA ne dispose d'aucun droit d'exécution.

## 2. Comptabilité de couverture (110 pratiques, sans arrondi complaisant)

Chaque pratique du référentiel est comptée dans exactement une catégorie
visible par l'assesseur (`summarizePracticeCoverage`, SSP §1/§7, props OSCAL) :

| Piste | Base de comptage | Preuve produite | Rafraîchissement |
|---|---|---|---|
| Contrôles techniques MeraglimFSO | **44 contrôles** du catalogue Défense, résultats par exécution importée | `assessment_results` + `evidence_files` (SHA-256) ; import par dossier (`POST /api/audit/import`) ou JSON direct (`POST /api/audit/import-bundle`, poste Windows) | À chaque exécution ; un PASS plus vieux que `AUDIT_STALE_DAYS` (30 j) sort du score effectif |
| Pratiques adressées par ces contrôles | Pratiques en base avec `controls` non vide — **calculé**, jamais déclaré (jeu de démonstration du seed : 28 = 8 couvertes + 20 avec écart) | `GET /api/audit/practices` (statuts par pratique et par run) | Par run importé |
| Pratiques organisationnelles hors outillage | **22 pratiques** listées dans `scripts/meraglim/config/practices-non-adressables.json` (AT, IR, MA, PS, PE, RA, CA…) | SSP §7 + props `organizational-practice` OSCAL (preuve attendue par pratique) + attestations ci-dessous | Revue ≤ 365 j par attestation |
| Attestations pour preuves non scriptées | Registre `practice_attestations` (compteur live : `attestedActivePractices` de `GET /api/audit/readiness`) | SHA-256 du document + référence de coffre + notes de revue (≥ 15 car.) + `expires_at` ≤ 365 j ; révocation motivée, tout est journalisé dans la chaîne HMAC | Expiration ≤ 365 j ; bandeau « expiring ≤ 30 j » dans le readiness |
| Pratiques restantes | **Total − union** (technique ∪ organisationnel, sans double comptage) | Identifiants listés un par un (`unaccountedIds`) dans le SSP ; jamais comptées conformes | POA&M avec propriétaire/échéance |

Un score de mode **Audit** n'est pas un score de certification : les
`WOULD_CHANGE` décrivent ce que `-Mode Apply` appliquerait, pas ce qui est
en place (voir le guide d'entretien, §3).

## 3. Matrice des points d'examen C3PAO

| Domaine | Pratiques (exemples) | Contrôle technique enforced | Preuve remise à l'assesseur |
|---|---|---|---|
| Access Control / Identity (AC, IA) | AC.L2-3.1.1, IA.L2-3.5.3 | RBAC par rôle ; MFA TOTP exigé sur les écritures sensibles (403 `MFA_REQUIRED`) ; détection des comptes AD dormants | Flags MFA des comptes, journal `auth.login`/`auth.mfa_enabled`, `GET /api/ad/report` |
| Audit & Accountability (AU) | AU.L2-3.3.1, AU.L2-3.3.8 | `audit_log` append-only (trigger anti-UPDATE/DELETE), chaînage HMAC-SHA256, ancrage périodique (6 h) | `GET /api/audit/chain`, `/api/health` (`auditChain.valid`), export de vérification |
| Configuration Mgmt (CM) | CM.L2-3.4.1/2 | Baseline MeraglimFSO (44 contrôles) ; binaires tiers épinglés SHA-256 ; OTA signé Ed25519 avec vagues | Manifestes signés, `node tools/verify-configs.mjs`, historique SCA |
| Incident Response (IR) | IR.L2-3.6.1/2 | Cycle de vie contraint `open → contained → eradicated → recovered → closed` ; collectes Velociraptor MFA + justification (dry-run par défaut) ; triage IA sans exécution | Chronologies d'incident, `forensic_artifacts` (SHA-256 ; jamais de `.pcap` en base) |
| Security Assessment / POA&M (CA, RA) | CA.L2-3.12.2/3, RA.L2-3.11.2 | **Gate de re-test** : `Closed` refusé (409 `POAM_RETEST_REQUIRED`) sans PASS technique post-remédiation frais ou acceptation de risque justifiée (≥ 20 car.) ; décroissance des preuves > 30 j + sweep quotidien | `poam_items` (`verified_by_assessment_result_id`, `closure_type`), POA&M OSCAL, logs de scans (webhook OpenVAS) |
| System/Comms Protection (SC, SI) | SC.L2-3.13.1/8/11, SI.L2-3.14.6 | Suricata EVE + tshark : classification FIPS des suites TLS, escalade des non-FIPS ; isolation pfSense réversible et bornée dans le temps (rollback + garde `soc.quarantine-rollback-guard`) ; DNS interne | `network_alarms` (`fips_compliant`), digests SHA-256 du vault `.pcap`, journaux d'isolation/rollback |
| Preuves organisationnelles (PE, PS, MP, AT…) | PE.L2-3.10.x, MP.L2-3.8.3, PS.L2-3.9.x | Attestations SHA-256 + vault + expiration (voir §2) — le document reste dans le coffre, seul le digest est en base | Binder `GET /api/audit/attestations`, readiness expirations |

## 4. Bundle d'artefacts à fournir avant la Phase 1

1. **OSCAL SSP + POA&M (1.1.3)** — `GET /api/reports/oscal?kind=bundle`
   (ou `POST /api/reports/generate {"format":"oscal"}`), scinder le bundle
   (`systemSecurityPlan` / `poamDocument`) puis valider avec oscal-cli :
   `oscal-cli ssp validate` / `oscal-cli poam validate`.
2. **Rapports lisibles** — `POST /api/reports/generate` avec
   `{type: ssp|poam|executive, format: pdf|md|html|csv}` (fichiers sous
   `REPORTS_DIR`, téléchargement confiné et journalisé).
3. **Preuve de chaîne** — sortie de `GET /api/audit/chain` après ancrage
   (`POST /api/audit/chain/anchor`, MFA).
4. **Journal live de l'enclave** — sortie de `tools/verify-live-enclave.sh`
   (santé, HMAC Suricata, Ollama, OSCAL, readiness) et du smoke test Windows
   `scripts/deploy/Invoke-LiveAuditSmokeTest.ps1` sur le poste cible,
   collées dans `docs/VERIFICATION.md`. **Non exécutés dans l'environnement
   de build** (pas de Docker/PowerShell/PostgreSQL) : à produire sur la cible.
5. **Binder d'attestations** — `GET /api/audit/attestations` + readiness ;
   documents correspondants dans le coffre (référence par `storage_ref`).
6. **Tests** — `npm test` (unitaire : 118 au 2.8.0) ; tests d'intégration
   PostgreSQL à rejouer sur la cible (baseline mainteneur : 11/11, §9 du README).

## 5. Réserves explicites (transparence d'évaluation)

* **Frontière FIPS** : `REQUIRE_FIPS_CRYPTO=true` exige un provider OpenSSL
  FIPS validé sur l'hôte (`--enable-fips`/`OPENSSL_CONF`) ; les capteurs
  open-source héritent du mode FIPS de l'OS sous-jacent. Sur un hôte non-FIPS,
  `/api/health` rapporte `cryptoFips:false` — l'écart est visible, pas masqué.
* **Double référentiel** : la correspondance DNSSI/DGSSI est **provisoire**
  (rejeu externe, migration 007) ; `SC.L2-3.13.11` est en équivalence
  `partial` — validation CMVP (US) et agrément DGSSI (MA) sont deux régimes
  distincts. Voir la fiche homologation DGSSI.
* **Intégrations live** : Wazuh, pfSense, AD, WinRM et la passerelle HTTP
  Velociraptor se prouvent sur le matériel cible (dry-run par défaut ;
  collecte réelle impossible sans passerelle configurée — réponse 503
  explicite plutôt que faux succès). Voir `docs/VERIFICATION.md`.
* **CodeQL** : les dernières alertes « sinks intentionnels » se solderont
  côté GitHub (exclusions de config + classements motivés, §8.3 de
  `docs/CODE-SCANNING.md`) — non actionnable depuis l'environnement de build.
