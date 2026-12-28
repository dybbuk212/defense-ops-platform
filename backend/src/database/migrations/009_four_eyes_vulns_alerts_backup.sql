-- 009_four_eyes_vulns_alerts_backup : séparation des tâches (four-eyes),
-- ingestion de vulnérabilités scanner → POA&M, journal d'alerting sortant
-- et registre de vérification de sauvegardes.
--
-- Invariants repris du dépôt :
--  - la table POA&M est `poam_items` (id texte « POAM-… », migration 002),
--    `closed_at` est une DATE, `control_id` référence `controls` (FK) ;
--  - les attestations (migration 007) n'avaient ni statut d'approbation ni
--    alerte d'expiration : on AJOUTE des colonnes, on ne modifie pas
--    `revoked_at`/`revoked_reason` qui gardent leur sémantique ;
--  - aucune migration ne crée de secret : les canaux d'alerte et le
--    répertoire de sauvegarde sont lus depuis l'environnement (config).

BEGIN;

-- ── 1. Four-eyes : proposition d'acceptation de risque sur POA&M ────────────
-- Une acceptation de risque (clôture sans PASS technique frais) exige deux
-- opérateurs distincts : le proposant (MFA) puis un approbateur différent.
-- La clôture technique par PASS frais reste possible par un seul opérateur
-- (preuve automatisée, pas un jugement humain) — voir audit-governance.
ALTER TABLE poam_items
  ADD COLUMN IF NOT EXISTS proposed_by text,
  ADD COLUMN IF NOT EXISTS proposed_at timestamptz,
  ADD COLUMN IF NOT EXISTS proposed_justification text,
  ADD COLUMN IF NOT EXISTS remediation_flag text;

-- ── 2. Four-eyes : approbation des attestations de preuves ─────────────────
-- Les attestations créées AVANT cette migration ont été enregistrées sous
-- l'ancien régime (un seul opérateur) : elles sont marquées 'approved' par
-- le backfill ci-dessous. Toute nouvelle attestation démarre en
-- 'pending_approval' (défaut de colonne ET valeur explicite du service) et
-- ne compte dans la couverture qu'une fois approuvée par un second
-- opérateur — jamais par son auteur (AC.L2-3.1.4).
ALTER TABLE practice_attestations
  ADD COLUMN IF NOT EXISTS approval_status text NOT NULL DEFAULT 'pending_approval'
    CHECK (approval_status IN ('pending_approval', 'approved', 'rejected')),
  ADD COLUMN IF NOT EXISTS approved_by text,
  ADD COLUMN IF NOT EXISTS approved_at timestamptz,
  ADD COLUMN IF NOT EXISTS approval_notes text,
  ADD COLUMN IF NOT EXISTS expiry_alerted_at timestamptz;

UPDATE practice_attestations
   SET approval_status = 'approved'
 WHERE approval_status = 'pending_approval';

CREATE INDEX IF NOT EXISTS idx_practice_attestations_status_expiry
  ON practice_attestations (approval_status, expires_at);

-- ── 3. Vulnérabilités scanner (OpenVAS/Greenbone, Nuclei, Wazuh) ────────────
-- RA.L2-3.11.2 (identifier les vulnérabilités) : un finding critique/élevé
-- ouvre automatiquement un POA&M rattaché à la pratique (practice_id), le
-- control_id restant NULL (la FK de poam_items vise les contrôles scriptés).
-- `cvss_score` est NULLABLE : Nuclei ne fournit pas de CVSS fiable, on ne
-- fabrique pas de score — la sévérité vient alors du scanner.
CREATE TABLE IF NOT EXISTS vulnerability_findings (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  scanner       text NOT NULL CHECK (scanner IN ('openvas', 'nuclei', 'wazuh-vuln')),
  cve_id        text NOT NULL,
  nvt_oid       text,
  host          text NOT NULL,
  port          integer NOT NULL DEFAULT 0,
  protocol      text,
  cvss_score    numeric(3,1) CHECK (cvss_score IS NULL OR cvss_score BETWEEN 0.0 AND 10.0),
  severity      text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
  title         text NOT NULL,
  solution      text NOT NULL DEFAULT '',
  poam_id       text REFERENCES poam_items(id) ON DELETE SET NULL,
  status        text NOT NULL DEFAULT 'open'
                  CHECK (status IN ('open', 'remediated', 'accepted')),
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (scanner, cve_id, host, port)
);

CREATE INDEX IF NOT EXISTS idx_vuln_findings_cvss
  ON vulnerability_findings (cvss_score DESC, status);

-- ── 4. Journal des alertes sortantes (webhook/SMTP) ─────────────────────────
-- Chaque tentative d'envoi critique est journalisée (canal, succès, détail
-- tronqué) SANS jamais stocker de secret : l'auditabilité prime sur le
-- contenu (le corps complet reste dans la chaîne d'audit via l'événement).
CREATE TABLE IF NOT EXISTS outbound_alerts (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  event_type     text NOT NULL,
  severity       text NOT NULL CHECK (severity IN ('critical', 'high', 'warning')),
  title          text NOT NULL,
  payload        jsonb NOT NULL DEFAULT '{}'::jsonb,
  channel        text NOT NULL CHECK (channel IN ('webhook', 'smtp', 'disabled')),
  delivered      boolean NOT NULL DEFAULT false,
  delivery_detail text,
  created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS outbound_alerts_created_idx
  ON outbound_alerts (created_at DESC);

-- ── 5. Registre de vérification des sauvegardes ────────────────────────────
-- Le job quotidien (backup.verify) hache l'archive la plus récente de
-- BACKUP_DIR, contrôle taille + en-tête, et fige la pointe de la chaîne
-- d'audit au moment de la vérification : preuve CP/contingency horodatée.
CREATE TABLE IF NOT EXISTS backup_verifications (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  archive_path   text NOT NULL,
  archive_sha256 char(64) NOT NULL,
  size_bytes     bigint NOT NULL,
  audit_chain_tip text NOT NULL,
  verified_ok    boolean NOT NULL,
  detail         text,
  created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS backup_verifications_created_idx
  ON backup_verifications (created_at DESC);

COMMIT;

-- DOWN
BEGIN;
DROP TABLE IF EXISTS backup_verifications;
DROP TABLE IF EXISTS outbound_alerts;
DROP TABLE IF EXISTS vulnerability_findings;
ALTER TABLE practice_attestations
  DROP COLUMN IF EXISTS expiry_alerted_at,
  DROP COLUMN IF EXISTS approval_notes,
  DROP COLUMN IF EXISTS approved_at,
  DROP COLUMN IF EXISTS approved_by,
  DROP COLUMN IF EXISTS approval_status;
ALTER TABLE poam_items
  DROP COLUMN IF EXISTS remediation_flag,
  DROP COLUMN IF EXISTS proposed_justification,
  DROP COLUMN IF EXISTS proposed_at,
  DROP COLUMN IF EXISTS proposed_by;
COMMIT;
