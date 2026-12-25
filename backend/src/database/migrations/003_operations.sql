-- 003_operations : agents, déploiements, incidents, OTA, DNS, trafic
BEGIN;

CREATE TABLE IF NOT EXISTS agents (
  id            text PRIMARY KEY,           -- identifiant Wazuh
  hostname      text NOT NULL,
  ip            inet,
  os_name       text,
  os_version    text,
  wazuh_version text,
  status        text NOT NULL DEFAULT 'unknown'
                CHECK (status IN ('active','disconnected','pending','never_connected','unknown')),
  group_name    text[] NOT NULL DEFAULT '{}',
  sysmon        boolean NOT NULL DEFAULT false,
  last_keepalive timestamptz,
  updated_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS deployments (
  id           bigserial PRIMARY KEY,
  hostname     text NOT NULL,
  profile      text NOT NULL,
  mode         text NOT NULL CHECK (mode IN ('dry-run','apply')),
  status       text NOT NULL DEFAULT 'pending'
               CHECK (status IN ('pending','running','success','failed','rolled-back')),
  requested_by text NOT NULL,
  requested_at timestamptz NOT NULL DEFAULT now(),
  finished_at  timestamptz,
  detail       jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS deployment_steps (
  id            bigserial PRIMARY KEY,
  deployment_id bigint NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
  step_no       integer NOT NULL,
  name          text NOT NULL,
  status        text NOT NULL CHECK (status IN ('pending','running','ok','failed','skipped')),
  output        text NOT NULL DEFAULT '',
  exit_code     integer,
  started_at    timestamptz,
  ended_at      timestamptz
);
CREATE INDEX IF NOT EXISTS deployment_steps_dep_idx ON deployment_steps(deployment_id, step_no);

CREATE TABLE IF NOT EXISTS incidents (
  id          text PRIMARY KEY,             -- INC-2026-0001
  title       text NOT NULL,
  severity    text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  status      text NOT NULL DEFAULT 'open'
              CHECK (status IN ('open','investigating','contained','eradicated','recovered','closed')),
  phase       text NOT NULL DEFAULT 'preparation'
              CHECK (phase IN ('preparation','detection','containment','eradication','recovery','lessons')),
  host        text,
  mitre       text[] NOT NULL DEFAULT '{}',
  detected_at timestamptz NOT NULL DEFAULT now(),
  closed_at   timestamptz,
  owner       text NOT NULL,
  summary     text NOT NULL DEFAULT '',
  playbook_id text,
  sla_due_at  timestamptz
);

CREATE TABLE IF NOT EXISTS incident_events (
  id          bigserial PRIMARY KEY,
  incident_id text NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  at          timestamptz NOT NULL DEFAULT now(),
  actor       text NOT NULL,
  kind        text NOT NULL CHECK (kind IN ('note','status','action','evidence','ai')),
  body        text NOT NULL
);
CREATE INDEX IF NOT EXISTS incident_events_inc_idx ON incident_events(incident_id, at DESC);

CREATE TABLE IF NOT EXISTS ota_packages (
  version     text PRIMARY KEY,
  channel     text NOT NULL CHECK (channel IN ('stable','beta','canary')),
  filename    text NOT NULL,
  sha256      char(64) NOT NULL,
  signature   text NOT NULL,
  size_bytes  bigint NOT NULL,
  published_at timestamptz NOT NULL DEFAULT now(),
  published_by text NOT NULL,
  notes       text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS ota_rollouts (
  id           bigserial PRIMARY KEY,
  version      text NOT NULL REFERENCES ota_packages(version),
  target_group text NOT NULL,
  stage        text NOT NULL CHECK (stage IN ('canary','pilot','broad')),
  status       text NOT NULL DEFAULT 'planned'
               CHECK (status IN ('planned','in_progress','paused','completed','aborted')),
  scheduled_at timestamptz,
  started_at   timestamptz,
  finished_at  timestamptz,
  success_count integer NOT NULL DEFAULT 0,
  failure_count integer NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS dns_overrides (
  id        bigserial PRIMARY KEY,
  host      text NOT NULL,
  domain    text NOT NULL,
  ip        inet NOT NULL,
  descr     text NOT NULL DEFAULT '',
  enabled   boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (host, domain)
);

CREATE TABLE IF NOT EXISTS traffic_events (
  id         bigserial PRIMARY KEY,
  at         timestamptz NOT NULL DEFAULT now(),
  kind       text NOT NULL CHECK (kind IN ('suricata','state','isolation','policy')),
  src_ip     inet,
  dest_ip    inet,
  signature  text,
  severity   text,
  detail     jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS isolation_tokens (
  id          text PRIMARY KEY,
  ip          inet NOT NULL,
  requested_by text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  rolled_back_at timestamptz,
  dry_run     boolean NOT NULL DEFAULT true,
  detail      jsonb NOT NULL DEFAULT '{}'::jsonb
);

COMMIT;
