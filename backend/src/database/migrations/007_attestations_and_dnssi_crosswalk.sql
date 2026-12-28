-- 007_attestations_and_dnssi_crosswalk : preuves attestées (SHA-256 + date de
-- revue) pour les pratiques non scriptées des 110 pratiques CMMC L2, et
-- table de correspondance CMMC ↔ référentiels tiers (DNSSI/DGSSI par défaut).
--
-- Invariants repris du dépôt : on ne stocke jamais le document lui-même,
-- seulement son empreinte SHA-256 et une référence de stockage d'enclave
-- (coffre), comme pour les .pcap de la télémétrie (migration 005).
--
-- ⚠️ SEED DNSSI PROVISOIRE : les couples (pratique CMMC ↔ identifiant DNSSI)
-- ci-dessous proviennent d'une revue externe et n'ont PAS été vérifiés
-- contre le référentiel officiel DGSSI. equivalence_level='partial' pour
-- SC.L2-3.13.11 rappelle que CMVP/FIPS (US) et agrément DGSSI (MA) sont deux
-- régimes cryptographiques distincts. À valider contre le référentiel
-- officiel avant tout usage d'homologation.

BEGIN;

CREATE TABLE IF NOT EXISTS practice_attestations (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  practice_id     text NOT NULL,
  artifact_title  text NOT NULL,
  artifact_type   text NOT NULL CHECK (artifact_type IN
                    ('policy_sop', 'training_record', 'physical_log', 'vendor_agreement', 'risk_assessment')),
  artifact_sha256 char(64) NOT NULL CHECK (artifact_sha256 ~ '^[a-fA-F0-9]{64}$'),
  storage_ref     text NOT NULL,
  review_notes    text NOT NULL,
  attested_by     text NOT NULL,
  attested_at     timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  revoked_at      timestamptz,
  revoked_reason  text
);
CREATE INDEX IF NOT EXISTS idx_practice_attestations_practice
  ON practice_attestations (practice_id, expires_at DESC);

CREATE TABLE IF NOT EXISTS framework_crosswalk (
  id                 serial PRIMARY KEY,
  cmmc_practice_id   text NOT NULL,
  target_framework   text NOT NULL DEFAULT 'DNSSI-V2',
  target_control_id  text NOT NULL,
  target_control_title text NOT NULL,
  equivalence_level  text NOT NULL CHECK (equivalence_level IN ('exact', 'partial', 'superset')),
  UNIQUE (cmmc_practice_id, target_framework, target_control_id)
);

INSERT INTO framework_crosswalk
  (cmmc_practice_id, target_framework, target_control_id, target_control_title, equivalence_level)
VALUES
  ('AC.L2-3.1.1',    'DNSSI-V2', 'DNSSI-CH05-5.1.1',  'Contrôle d’accès et gestion des habilitations', 'exact'),
  ('AT.L2-3.2.1',    'DNSSI-V2', 'DNSSI-CH04-4.2.1',  'Sensibilisation et formation à la SSI', 'exact'),
  ('AU.L2-3.3.1',    'DNSSI-V2', 'DNSSI-CH09-9.4.1',  'Journalisation des événements et traçabilité', 'exact'),
  ('CM.L2-3.4.1',    'DNSSI-V2', 'DNSSI-CH09-9.1.2',  'Durcissement et gestion des configurations', 'exact'),
  ('IA.L2-3.5.3',    'DNSSI-V2', 'DNSSI-CH05-5.3.2',  'Authentification forte multi-facteurs (MFA)', 'exact'),
  ('IR.L2-3.6.1',    'DNSSI-V2', 'DNSSI-CH11-11.1.1', 'Gestion et notification des incidents de sécurité (maCERT)', 'superset'),
  ('MP.L2-3.8.3',    'DNSSI-V2', 'DNSSI-CH08-8.3.1',  'Effacement sécurisé et destruction des supports', 'exact'),
  ('PE.L2-3.10.1',   'DNSSI-V2', 'DNSSI-CH07-7.1.1',  'Protection physique des locaux et zones sensibles', 'exact'),
  ('PS.L2-3.9.1',    'DNSSI-V2', 'DNSSI-CH04-4.1.1',  'Vérification des antécédents et clauses de confidentialité', 'exact'),
  ('SC.L2-3.13.11',  'DNSSI-V2', 'DNSSI-CH06-6.1.1',  'Conformité cryptographique (agrément DGSSI / FIPS)', 'partial')
ON CONFLICT DO NOTHING;

COMMIT;

-- DOWN
BEGIN;
DROP TABLE IF EXISTS framework_crosswalk;
DROP TABLE IF EXISTS practice_attestations;
COMMIT;
