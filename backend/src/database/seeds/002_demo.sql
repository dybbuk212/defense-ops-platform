-- 002_demo.sql — jeu de démonstration (agents, incidents, OTA, DNS, trafic).
-- Ces lignes portent le préfixe DEMO- pour être identifiables et supprimables :
--   DELETE FROM agents WHERE id LIKE 'DEMO-%';
BEGIN;

INSERT INTO agents (id, hostname, ip, os_name, os_version, wazuh_version, status, group_name, sysmon, last_keepalive) VALUES
  ('DEMO-001', 'POSTE-DEMO',  '10.0.10.21', 'Windows', '11 Pro 23H2',   'v4.7.3', 'active',      ARRAY['postes','defense'], true,  now() - interval '2 minutes'),
  ('DEMO-002', 'POSTE-DEMO2', '10.0.10.22', 'Windows', '10 Pro 22H2',   'v4.7.3', 'disconnected', ARRAY['postes'],          true,  now() - interval '3 days'),
  ('DEMO-003', 'SRV-FICHIERS', '10.0.20.10', 'Windows', 'Server 2019',  'v4.7.3', 'active',      ARRAY['serveurs'],        false, now() - interval '1 minute')
ON CONFLICT (id) DO NOTHING;

INSERT INTO incidents (id, title, severity, status, phase, host, mitre, detected_at, owner, summary, sla_due_at) VALUES
  ('DEMO-INC-0001', 'Sysmon : accès LSA suspect (mimikatz-like)', 'high', 'investigating', 'containment',
   'POSTE-DEMO', ARRAY['T1003.001'], now() - interval '4 hours', 'SOC', 
   'Règle Wazuh 92650 déclenchée deux fois en 90 s. Poste isolé en attente de validation.', now() + interval '20 hours'),
  ('DEMO-INC-0002', 'Échecs d’authentification répétés (SSH interne)', 'medium', 'open', 'detection',
   'SRV-FICHIERS', ARRAY['T1110'], now() - interval '1 day', 'SOC',
   'Règle 5710 : 42 échecs en 10 minutes depuis 10.0.10.21.', now() + interval '2 days')
ON CONFLICT (id) DO NOTHING;

INSERT INTO incident_events (incident_id, actor, kind, body) VALUES
  ('DEMO-INC-0001', 'soc@local', 'status', 'Statut → investigating (phase containment).'),
  ('DEMO-INC-0001', 'soc@local', 'action', 'Isolation pfSense demandée en dry-run (rollback 900 s).')
ON CONFLICT DO NOTHING;

INSERT INTO dns_overrides (host, domain, ip, descr) VALUES
  ('wazuh', 'corp.local', '10.0.0.10', 'Manager Wazuh (démo)'),
  ('pfsense', 'corp.local', '10.0.0.1', 'Pare-feu (démo)')
ON CONFLICT (host, domain) DO NOTHING;

INSERT INTO notifications (severity, title, body, target) VALUES
  ('warning', 'Agent DEMO-002 déconnecté depuis 3 jours', 'Vérifier le service wazuh-agent et la connectivité.', 'POSTE-DEMO2'),
  ('info', 'Jeu de démonstration chargé', 'Les enregistrements DEMO-* peuvent être supprimés sans impact.', NULL)
ON CONFLICT DO NOTHING;

COMMIT;
