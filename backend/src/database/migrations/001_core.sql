-- 001_core : socle (identités, chaîne d'audit, notifications, jobs)
BEGIN;

CREATE TABLE IF NOT EXISTS schema_migrations (
  version     text PRIMARY KEY,
  applied_at  timestamptz NOT NULL DEFAULT now(),
  checksum    text NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id             serial PRIMARY KEY,
  email          text NOT NULL UNIQUE CHECK (email ~* '^[^@\s]+@[^@\s]+\.[a-z]{2,}$'),
  display_name   text NOT NULL,
  role           text NOT NULL CHECK (role IN ('admin','auditor','operator','viewer')),
  password_hash  text NOT NULL,
  mfa_secret     text,
  mfa_enabled    boolean NOT NULL DEFAULT false,
  disabled       boolean NOT NULL DEFAULT false,
  created_at     timestamptz NOT NULL DEFAULT now(),
  last_login_at  timestamptz,
  failed_logins  integer NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
  id          bigserial PRIMARY KEY,
  user_id     integer NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash  text NOT NULL UNIQUE,
  user_agent  text NOT NULL DEFAULT '',
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  revoked_at  timestamptz
);
CREATE INDEX IF NOT EXISTS refresh_tokens_user_idx ON refresh_tokens(user_id);

-- Chaîne d'audit : append-only, séquence contiguë, hash chaîné.
CREATE TABLE IF NOT EXISTS audit_log (
  seq        bigint PRIMARY KEY,
  at         timestamptz NOT NULL,
  actor      text NOT NULL,
  action     text NOT NULL,
  target     text,
  payload    jsonb NOT NULL DEFAULT '{}'::jsonb,
  prev_hash  char(64) NOT NULL,
  hash       char(64) NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_log_at_idx ON audit_log(at DESC);

-- Interdiction de UPDATE/DELETE : garantit l'append-only au niveau base.
CREATE OR REPLACE FUNCTION audit_log_immutable() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit_log est append-only (opération % refusée)', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_log_no_update ON audit_log;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();

CREATE TABLE IF NOT EXISTS notifications (
  id               bigserial PRIMARY KEY,
  at               timestamptz NOT NULL DEFAULT now(),
  severity         text NOT NULL CHECK (severity IN ('info','warning','critical')),
  title            text NOT NULL,
  body             text NOT NULL DEFAULT '',
  target           text,
  acknowledged     boolean NOT NULL DEFAULT false,
  acknowledged_by  text,
  acknowledged_at  timestamptz
);

CREATE TABLE IF NOT EXISTS job_runs (
  id          bigserial PRIMARY KEY,
  job_name    text NOT NULL,
  started_at  timestamptz NOT NULL,
  duration_ms integer NOT NULL DEFAULT 0,
  status      text NOT NULL CHECK (status IN ('ok','error')),
  detail      jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS job_runs_name_idx ON job_runs(job_name, started_at DESC);

COMMIT;
