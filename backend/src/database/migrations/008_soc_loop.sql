-- 008_soc_loop : boucle SOC — alerte de réintégration d'un hôte après
-- rollback d'isolation pfSense tant que l'incident lié est encore ouvert.
--
-- Le lien isolation ↔ incident se fait par IP (isolation_tokens.ip = hôte de
-- l'incident) : la table ne porte pas d'incident_id (voir migration 003).
-- rollback_alerted garantit une seule alerte par token, sans spam du job.

BEGIN;

ALTER TABLE isolation_tokens
  ADD COLUMN IF NOT EXISTS rollback_alerted boolean NOT NULL DEFAULT false;

CREATE INDEX IF NOT EXISTS isolation_rollback_alert_idx
  ON isolation_tokens (rolled_back_at)
  WHERE rolled_back_at IS NOT NULL AND rollback_alerted = false;

COMMIT;

-- DOWN
BEGIN;
DROP INDEX IF EXISTS isolation_rollback_alert_idx;
ALTER TABLE isolation_tokens DROP COLUMN IF EXISTS rollback_alerted;
COMMIT;
