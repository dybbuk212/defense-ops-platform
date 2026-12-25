-- Journal d'événements de périphérie (Access, workers). Volontairement limité
-- à des métadonnées : aucune donnée personnelle, aucun secret.
CREATE TABLE IF NOT EXISTS edge_events (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  at         TEXT NOT NULL DEFAULT (datetime('now')),
  worker     TEXT NOT NULL CHECK (worker IN ('ai-gateway','wazuh-proxy','ota-distributor','access')),
  action     TEXT NOT NULL,
  outcome    TEXT NOT NULL CHECK (outcome IN ('ok','denied','error')),
  subject    TEXT,
  detail     TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_edge_at ON edge_events(at DESC);
CREATE INDEX IF NOT EXISTS idx_edge_worker ON edge_events(worker, outcome);
