# Gouvernance, alerting sortant et preuve de sauvegarde (2.9.0)

Ce document décrit les cinq boucles ajoutées en 2.9.0 par-dessus le cœur
2.8.0, leurs contrats réels et — explicitement — ce qu'elles ne font pas.

## 1. Séparation des tâches (four-eyes, AC.L2-3.1.4)

Deux gestes humains exigent **deux opérateurs distincts** (comptes MFA,
garde `audit:write`) :

| Geste | Proposition | Approbation | Effet |
|---|---|---|---|
| Acceptation de risque POA&M | `POST /api/audit/poam/:id/propose-acceptance` `{justification ≥ 20 car., remediationFlag?}` | `POST /api/audit/poam/:id/approve-acceptance` (second opérateur) | Clôture via le gate 2.7.0 avec la justification du proposant ; événement `poam.risk_acceptance.approved_4eyes` |
| Attestation de preuve | `POST /api/audit/attestations` (démarre `pending_approval`) | `POST /api/audit/attestations/:id/approve` (second opérateur) | Compte dans la couverture (`/readiness`) seulement après approbation |

- Auto-approbation ⇒ **403 `SEPARATION_OF_DUTIES_VIOLATION`**, journalisée
  (`*.self_approval_blocked`). Comparaison des emails insensible à la
  casse et aux espaces.
- Rejets motivés : `…/reject-acceptance` et `…/attestations/:id/reject`
  (motif ≥ 15 caractères, second opérateur également).
- **Le gate de clôture 2.7.0 applique la même règle en défense en
  profondeur** : depuis 2.9.0, une clôture par acceptation de risque via
  `PATCH /poam/:id {status:'Closed', justification}` sans proposition
  préalable est refusée **409 `POAM_PROPOSAL_REQUIRED`**, et avec sa propre
  proposition **403**. La voie technique (PASS frais postérieur à
  l’ouverture) reste mono-opérateur : preuve automatisée, pas jugement.
- Les attestations antérieures à la migration 009 sont backfillées
  `approved` (ancien régime mono-opérateur, assumé dans la migration).

## 2. Remédiation POA&M (pont dry-run)

`POST /api/audit/poam/:id/remediation-plan` (MFA `audit:write`) :

- `MeraglimFSO_v4.3-DEFENSE.ps1` n’expose **aucun sélecteur par contrôle** :
  il applique par profil (`-HardeningProfile`) avec des interrupteurs
  (`-DisableRdp`, `-InstallSysmon`…). Le pont ne fabrique donc aucun mapping
  contrôle → flag.
- Si le POA&M porte un `remediation_flag` annoté (via la proposition
  four-eyes), il est validé contre les **vrais paramètres parsés du script**
  (`deploy-plan.service`) ; s’il est traduisible en `PlanOptions`, un plan
  **Audit dry-run** (`buildPlan`) est retourné. Paramètre inconnu ou à
  valeur ⇒ `remediationAvailable=false` avec la raison exacte.
- Sans flag, la réponse dit la marche par profil. **Aucune exécution n’est
  déclenchée par ce pont** : l’Apply reste l’assistant Deploy (MFA,
  dry-run, justification), puis ré-import de la preuve
  (`Invoke-LiveAuditSmokeTest.ps1` / `import-bundle`) — la clôture exigera
  le PASS frais (boucle fermée 2.7.0) ou une acceptation four-eyes.

## 3. Ingestion vulnérabilités scanner → POA&M (RA.L2-3.11.2)

`POST /api/audit/vulns/import` (MFA `audit:write`) :

```jsonc
// OpenVAS / Greenbone / Wazuh — forme normalisée (alias tolérés : CVE, cvss_score, ip…)
{ "scanner": "openvas",
  "findings": [{ "cveId": "CVE-2021-44228", "host": "srv-log", "port": 8080,
                 "cvss": 9.8, "title": "…", "solution": "…" }] }
// …ou export brut : { "scanner": "openvas", "payload": { "results": [ …GSA… ] } }
// Nuclei — JSONL : { "scanner": "nuclei", "text": "<une ligne JSON par finding>" }
```

- Déduplication `(scanner, cve_id, host, port)` ; un finding **revu** met à
  jour `last_seen_at` (et repasse `open` s’il était `remediated`).
- **Critique/élevé ou CVSS ≥ 7** ⇒ POA&M `RA.L2-3.11.2` à identifiant
  déterministe `POAM-VULN-<sha256[:10]>` (réimport idempotent), échéance 30 j.
- Nuclei : CVE extraite des tags (repli `NUCLEI-<templateID>`), `cvss_score`
  laissé **NULL** quand le scanner ne le fournit pas — jamais fabriqué.

## 4. Alerting sortant critique

`dispatchEnclaveAlert` (`backend/src/services/critical-alerter.service.ts`)
est appelé par : la garde de rollback d’isolation (hôte réintégré, incident
ouvert), le sweep d’expiration des attestations (< 30 j, une alerte par
attestation, job quotidien `alerts.attestation-expiry`), le job de
sauvegarde en échec, et les échecs de chaîne d’audit (démarrage / ancre 6 h).

Canaux, dans l’ordre : **webhook** `ALERT_WEBHOOK_URL` (corps JSON signé
`X-Enclave-Sig: sha256=<HMAC>` sur le corps exact si `ALERT_WEBHOOK_SECRET`
est défini ; formats Slack `{text}` et Teams MessageCard détectés selon
l’URL), puis **relais SMTP interne** (`SMTP_HOST/PORT/USER/PASS/FROM`,
`ALERT_EMAIL_TO`). Aucun canal ⇒ tentative journalisée
`channel='disabled', delivered=false`. Chaque tentative est inscrite dans
`outbound_alerts` (migration 009) et dans la chaîne d’audit
(`alert.dispatched`) — best-effort : un incident d’alerte ne fait jamais
échouer le job appelant. En production, `ALERT_WEBHOOK_URL` doit être
interne à l’enclave ou HTTPS (`productionSafetyIssues`).

Contrairement à `NOTIFY_WEBHOOK_URL` (notifications internes du panneau,
non signées), ce canal est celui qui réveille l’astreinte SOC/maCERT.

## 5. Preuve de sauvegarde (CP.L2-3.9 / contingence DNSSI)

**Création (hôte, hors API)** — l’image API n’embarque pas `pg_dump` :

```bash
# cron HÔTE (ex. quotidien 02:00) — exemple à adapter (identifiants via vault)
pg_dump -Fc -h 127.0.0.1 -U defenseops -d defensecompliance \
  -f /mnt/offbox/backup-YYYYMMDD.dump
gpg --batch --yes --symmetric --output /mnt/offbox/backup-YYYYMMDD.dump.gpg \
  /mnt/offbox/backup-YYYYMMDD.dump && rm /mnt/offbox/backup-YYYYMMDD.dump
# copie hors instance (rsync/S3 compatible…) vers le montage BACKUP_DIR
```

**Vérification (plateforme)** : le job quotidien `backup.verify` hashe
l’archive la plus récente de `BACKUP_DIR` en streaming, contrôle taille
(≥ 1024 octets) et en-tête (`PGDMP` pour pg_dump custom, magic gzip, SQL
reconnaissable ; formats chiffrés opaques validés sur la présence de
contenu), inscrit le résultat + la **pointe de la chaîne d’audit** dans
`backup_verifications`, journalise `backup.verified` /
`backup.verification_failed`, et alerte en critique en cas d’échec ou
d’absence d’archive. `BACKUP_DIR` vide ⇒ job désactivé, rien de simulé.

Restent à la charge de l’hôte : la rotation/rétention des archives, la
copie hors instance, la **séquestration des clés** (référence vault pour la
symétrique gpg ci-dessus — jamais dans `.env` du dépôt) et le test de
restauration périodique (procédures `docs/RUNBOOKS/`).
