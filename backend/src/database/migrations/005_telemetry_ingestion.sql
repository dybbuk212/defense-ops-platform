-- 005_telemetry_ingestion : alarmes réseau (Suricata eve + métadonnées tshark)
-- et collectes forensiques Velociraptor déclenchées depuis un incident.
--
-- Adapté aux conventions existantes du dépôt (le brouillon d'origine
-- supposait des UUID partout) :
--  - incidents.id est en TEXT (« INC-2026-0001 »)  → FK incident_id en text ;
--  - users.id est un serial integer               → requested_by en integer ;
--  - les .pcap restent dans le stockage de l'enclave : seules l'empreinte
--    SHA-256 et la référence de stockage sont conservées ici (vue webShark).
-- Aucun payload CUI en clair dans cette table.

BEGIN;

CREATE TABLE IF NOT EXISTS network_alarms (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  source          text NOT NULL CHECK (source IN ('suricata', 'tshark', 'velociraptor', 'wazuh')),
  signature_id    text,
  severity        integer NOT NULL CHECK (severity BETWEEN 1 AND 4),
  category        text NOT NULL,
  src_ip          inet,
  src_port        integer CHECK (src_port IS NULL OR (src_port BETWEEN 0 AND 65535)),
  dest_ip         inet,
  dest_port       integer CHECK (dest_port IS NULL OR (dest_port BETWEEN 0 AND 65535)),
  proto           text,
  tls_version     text,
  tls_cipher      text,
  fips_compliant  boolean,
  pcap_sha256     char(64) CHECK (pcap_sha256 IS NULL OR pcap_sha256 ~ '^[a-fA-F0-9]{64}$'),
  pcap_path       text,
  raw_metadata    jsonb NOT NULL DEFAULT '{}'::jsonb,
  incident_id     text REFERENCES incidents(id) ON DELETE SET NULL,
  observed_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_network_alarms_observed ON network_alarms (observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_network_alarms_severity ON network_alarms (severity, fips_compliant);
CREATE INDEX IF NOT EXISTS idx_network_alarms_incident ON network_alarms (incident_id);

CREATE TABLE IF NOT EXISTS forensic_artifacts (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  incident_id     text REFERENCES incidents(id) ON DELETE CASCADE,
  client_id       text NOT NULL,
  hostname        text NOT NULL DEFAULT '',
  flow_id         text NOT NULL UNIQUE,
  artifact_name   text NOT NULL,
  status          text NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed', 'dry_run')),
  result_summary  jsonb NOT NULL DEFAULT '{}'::jsonb,
  sha256_digest   char(64) CHECK (sha256_digest IS NULL OR sha256_digest ~ '^[a-fA-F0-9]{64}$'),
  justification   text NOT NULL DEFAULT '',
  requested_by    integer NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  created_at      timestamptz NOT NULL DEFAULT now(),
  completed_at    timestamptz
);
CREATE INDEX IF NOT EXISTS idx_forensic_incident ON forensic_artifacts (incident_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_forensic_status ON forensic_artifacts (status);

COMMIT;

-- DOWN
BEGIN;
DROP TABLE IF EXISTS forensic_artifacts;
DROP TABLE IF EXISTS network_alarms;
COMMIT;
