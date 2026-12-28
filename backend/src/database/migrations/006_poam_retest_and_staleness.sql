-- 006_poam_retest_and_staleness : clôture POA&M en boucle fermée (preuve de
-- re-test technique ou acceptation de risque explicite) et fraîcheur des
-- preuves d'audit (décroissance à AUDIT_STALE_DAYS, défaut 30 jours).
--
-- Adapté au schéma réel du dépôt :
--  - la table est poam_items (id texte « POAM-0001 »), opened_at est une DATE ;
--  - les résultats vivent dans assessment_results (result PASS/FAILED/…),
--    sans checked_at : l'instant de vérification est assessments.generated_at
--    (jointure par run_id) ;
--  - l'univers technique est controls (44 contrôles scriptés).
-- Voir backend/src/modules/audit/audit-governance.service.ts.

BEGIN;

ALTER TABLE poam_items
  ADD COLUMN IF NOT EXISTS verified_by_assessment_result_id bigint
    REFERENCES assessment_results(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS closure_type text
    CHECK (closure_type IS NULL OR closure_type IN ('technical_retest', 'risk_acceptance')),
  ADD COLUMN IF NOT EXISTS closure_justification text,
  ADD COLUMN IF NOT EXISTS closed_by text,
  ADD COLUMN IF NOT EXISTS closure_verified_at timestamptz;

ALTER TABLE controls
  ADD COLUMN IF NOT EXISTS stale_alerted_at timestamptz;

CREATE INDEX IF NOT EXISTS assessments_generated_idx ON assessments (generated_at DESC);

COMMIT;

-- DOWN
BEGIN;
DROP INDEX IF EXISTS assessments_generated_idx;
ALTER TABLE controls DROP COLUMN IF EXISTS stale_alerted_at;
ALTER TABLE poam_items
  DROP COLUMN IF EXISTS verified_by_assessment_result_id,
  DROP COLUMN IF EXISTS closure_type,
  DROP COLUMN IF EXISTS closure_justification,
  DROP COLUMN IF EXISTS closed_by,
  DROP COLUMN IF EXISTS closure_verified_at;
COMMIT;
