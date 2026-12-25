-- 002_cmmc : référentiel CMMC 2.0 niveau 2, évaluations, POA&M, preuves
BEGIN;

CREATE TABLE IF NOT EXISTS controls (
  control_id   text PRIMARY KEY,
  phase        text NOT NULL,
  title        text NOT NULL,
  severity     text NOT NULL CHECK (severity IN ('Low','Medium','High','Critical')),
  cis          text,
  nist         text,
  nist_800_171 text,
  cmmc         text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS controls_cmmc_idx ON controls(cmmc);

CREATE TABLE IF NOT EXISTS practices (
  practice_id  text PRIMARY KEY,             -- AC.L2-3.1.1
  requirement  text NOT NULL,                -- 3.1.1
  family       text NOT NULL,                -- 3.1
  domain       text NOT NULL,                -- AC
  level        smallint NOT NULL DEFAULT 2,
  title        text NOT NULL DEFAULT '',
  controls     text[] NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS assessments (
  id           bigserial PRIMARY KEY,
  run_id       text NOT NULL UNIQUE,
  host         text NOT NULL,
  mode         text NOT NULL CHECK (mode IN ('Audit','Apply')),
  profile      text NOT NULL,
  script_ver   text,
  generated_at timestamptz NOT NULL,
  imported_at  timestamptz NOT NULL DEFAULT now(),
  imported_by  text NOT NULL DEFAULT 'system',
  score        jsonb NOT NULL DEFAULT '{}'::jsonb,
  source_file  text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS assessment_results (
  id          bigserial PRIMARY KEY,
  run_id      text NOT NULL REFERENCES assessments(run_id) ON DELETE CASCADE,
  control_id  text NOT NULL REFERENCES controls(control_id),
  result      text NOT NULL CHECK (result IN ('PASS','WOULD_CHANGE','APPLIED','FAILED','SKIPPED')),
  previous    text NOT NULL DEFAULT '',
  current     text NOT NULL DEFAULT '',
  detail      text NOT NULL DEFAULT '',
  severity    text NOT NULL DEFAULT 'Medium'
);
CREATE INDEX IF NOT EXISTS assessment_results_run_idx ON assessment_results(run_id);
CREATE INDEX IF NOT EXISTS assessment_results_control_idx ON assessment_results(control_id);

CREATE TABLE IF NOT EXISTS poam_items (
  id             text PRIMARY KEY,            -- POAM-0001
  weakness       text NOT NULL,
  control_id     text REFERENCES controls(control_id),
  practice_id    text,
  title          text NOT NULL DEFAULT '',
  severity       text NOT NULL CHECK (severity IN ('Low','Medium','High','Critical')),
  current_state  text NOT NULL DEFAULT '',
  owner          text NOT NULL DEFAULT 'ISSO',
  status         text NOT NULL DEFAULT 'Open'
                 CHECK (status IN ('Open','InProgress','Mitigated','Accepted','Closed')),
  opened_at      date NOT NULL DEFAULT current_date,
  due_date       date,
  closed_at      date,
  milestone_pct  smallint NOT NULL DEFAULT 0 CHECK (milestone_pct BETWEEN 0 AND 100),
  notes          text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS poam_status_idx ON poam_items(status, due_date);

CREATE TABLE IF NOT EXISTS evidence_files (
  id           bigserial PRIMARY KEY,
  run_id       text,
  filename     text NOT NULL,
  sha256       char(64) NOT NULL,
  bytes        bigint NOT NULL,
  kind         text NOT NULL CHECK (kind IN ('state','evidence','journal','summary','practices','report','other')),
  collected_at timestamptz NOT NULL DEFAULT now(),
  acknowledged_by text,
  UNIQUE (sha256, filename)
);

COMMIT;
