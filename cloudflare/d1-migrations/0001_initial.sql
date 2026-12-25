-- Cloudflare D1 — base de bord (données non sensibles : métriques agrégées,
-- manifestes OTA, inventaire anonymisé). La base PostgreSQL reste la source
-- de vérité ; D1 sert aux lectures rapides en périphérie.
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS ota_manifest (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  channel     TEXT NOT NULL CHECK (channel IN ('stable','beta','canary')),
  version     TEXT NOT NULL,
  filename    TEXT NOT NULL,
  sha256      TEXT NOT NULL,
  signature   TEXT NOT NULL,
  bytes       INTEGER NOT NULL,
  published_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (channel, version)
);

CREATE TABLE IF NOT EXISTS fleet_snapshot (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  taken_at    TEXT NOT NULL DEFAULT (datetime('now')),
  total       INTEGER NOT NULL,
  active      INTEGER NOT NULL,
  disconnected INTEGER NOT NULL,
  outdated    INTEGER NOT NULL,
  source      TEXT NOT NULL DEFAULT 'wazuh-sync'
);

CREATE TABLE IF NOT EXISTS compliance_snapshot (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  taken_at      TEXT NOT NULL DEFAULT (datetime('now')),
  run_id        TEXT NOT NULL,
  host          TEXT NOT NULL,
  score_pct     REAL NOT NULL,
  pass_count    INTEGER NOT NULL,
  would_change  INTEGER NOT NULL,
  failed_count  INTEGER NOT NULL,
  skipped       INTEGER NOT NULL,
  practices_total INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ota_channel ON ota_manifest(channel, published_at DESC);
CREATE INDEX IF NOT EXISTS idx_compliance_taken ON compliance_snapshot(taken_at DESC);
