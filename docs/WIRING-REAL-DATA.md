# Câbler toute la pile avec des données réelles — mode d'emploi

Principe (inchangé) : **l'API Express est la source de vérité.** Les
capteurs poussent ou exposent des données ; l'API normalise, déduplique,
journalise (chaîne HMAC) et sert l'UI. Aucun capteur n'exécute d'action ;
le containment reste un geste analyste (MFA TOTP + justification ≥ 15 car.).

```
Windows (DSC+Sysmon, agent Wazuh) ─┐
Suricata eve.json ────────────────┤ pull (collecteur) ou push (webhook)
Wazuh indexer ────────────────────┤
OpenVAS/GVM ──────────────────────┤
Velociraptor (fin de flow) ───────┘
        │  JSON normalisé + HMAC
        ▼
┌─────────────────────────────── Express API ───────────────────────────────┐
│ webhooks/collectors → incidents · traffic_events · poam_items · evidence  │
│ triage IA locale (Ollama, redacté) → événement `ai` sur l'incident        │
│ sortant : IRIS (cas miroir) + Shuffle (workflow)                          │
│ GET /api/soc/summary → agrégats temps réel                                │
└───────────────────────────────────────────────────────────────────────────┘
        │  API REST / JWT + MFA (inchangés)
        ▼
UI : dashboards SOC (mode API = incidents réels) · pages plateforme (API réelle)
```

## 1. Activer (`.env`, puis redémarrer l'API)

```env
# IA locale
AI_PROVIDER=ollama
OLLAMA_BASE_URL=http://127.0.0.1:11434     # hôte GPU, ou http://ollama:11434 en compose
OLLAMA_MODEL=qwen2.5:14b                   # ou qwen2.5:32b / phi4 selon le GPU

# Webhooks capteurs (push)
WEBHOOKS_ENABLED=true
WEBHOOK_SECRET=<secret long aléatoire>

# Collecteurs pull (au choix, en plus ou à la place des webhooks)
SURICATA_EVE_PATH=/var/log/suricata/eve.json
WAZUH_ALERTS_POLL_ENABLED=true
WAZUH_ALERTS_MIN_LEVEL=8

# Sortant IRIS / Shuffle
IRIS_API_URL=http://iris:8000/api
IRIS_API_KEY=<clé API IRIS>
SHUFFLE_WEBHOOK_URL=https://<shuffle>/api/v1/webhooks/<id-workflow>
```

Modèles Ollama : `ollama pull qwen2.5:14b` sur l'hôte GPU (compose :
`docker compose exec ollama ollama pull qwen2.5:14b`, profil `ai`).

## 2. Par source — branchement concret

### Suricata (réseau) — deux chemins au choix
- **Pull (zéro config capteur)** : monter/partager `eve.json` du capteur
  vers l'API (`SURICATA_EVE_PATH`). Le collecteur lit les lignes
  `event_type=alert` en incrémental (rotation gérée), déduplique 24 h
  par titre+hôte, alimente incidents + page Trafic.
- **Push** : forward Suricata → `POST /api/webhooks/suricata` avec
  `x-defense-signature` HMAC. Ajouter `evidence_sha256` = hash du pcap
  produit par le hook `tshark -a duration:30 -w …` côté capteur
  (Logique B de votre plan) : il est rattaché à l'incident comme preuve.

### Wazuh (endpoints/SCA) — deux chemins au choix
- **Pull** : `WAZUH_ALERTS_POLL_ENABLED=true` — l'API interroge
  l'indexer (client existant `searchAlerts`, niveau ≥
  `WAZUH_ALERTS_MIN_LEVEL`) toutes les `WAZUH_ALERTS_POLL_MS`.
- **Push** : hook manager → `POST /api/webhooks/wazuh`.
- L'inventaire agents/SCA existant (`/agents`, conformité) est déjà réel.

### OpenVAS → POA&M (hebdomadaire)
Worker léger (ex. Python `python-gvm` sur le socle GVM) qui convertit le
rapport authentifié en JSON :

```bash
curl -X POST $API/api/webhooks/openvas -H "x-webhook-secret: $WEBHOOK_SECRET" \
  -d '{"findings":[{"host":"10.0.0.21","name":"OpenSSH < 9.8","cve":"CVE-2024-6387","cvss":8.1,"port":22}]}'
```

Seuils appliqués côté API : **CVSS ≥ 7.0** (ou sévérité déclarée
High/Critical) → POA&M `POAM-VULN-…` (anti-doublon), sinon compté
`belowThreshold` dans l'audit. Planifiez le scan dans GSA (hebdomadaire)
+ le worker en cron/Shuffle.

### Velociraptor (forensique)
- **Fin de flow** : un workflow Shuffle ou un hook Velociraptor poste
  `{flow_id, host, artifact, evidence_sha256, summary}` sur
  `/api/webhooks/velociraptor` → événement `evidence` sur l'incident
  ouvert de l'hôte (ou journal d'audit seul).
- **Collecte à la demande (étape suivante)** : client gRPC
  (`VELOCIRAPTOR_GRPC_URL`, mTLS) appelé **après** approbation MFA —
  jamais depuis un webhook. Même porte que l'isolation pfSense existante.

### Shuffle (glue SOAR)
Workflow type : trigger webhook Suricata/Wazuh → (optionnel) capture
`tshark` sur le capteur → hash SHA-256 → enrichissement Ollama →
`POST /api/incidents` (ou webhook d'ingestion) + cas IRIS. Dans l'autre
sens, la plateforme appelle votre URL Shuffle (`SHUFFLE_WEBHOOK_URL`)
à chaque création d'incident (`event: incident.created`).

### DFIR-IRIS (cas)
Chaque incident créé (UI, webhook, collecteur) est synchronisé
automatiquement si `IRIS_API_URL`/`IRIS_API_KEY` sont configurés :
`POST {IRIS_API_URL}/cases?api_key=…` avec sévérité capitalisée ;
succès/échec journalisés (`iris.sync`), jamais bloquants.

### pfSense CE + Unbound (existant, déjà réel)
Inchangé : l'API parle à pfSense (alias temporisés ≤ 3600 s, rollback
auto) et Unbound (sinkholes DNS) avec les identifiants `.env`
(`PFSENSE_API_*`). La validation par un analyste (MFA + justification)
reste la porte d'entrée — les webhooks ne peuvent pas isoler seuls.

### PowerShell DSC + Sysmon (existant, déjà réel)
Inchangé : plan dry-run par défaut depuis l'UI Déploiement, exécution
seulement armée + MFA. Les runs importés (`POST /api/audit/import`)
alimentent contrôles/POA&M/OSCAL.

## 3. Ce que l'UI affiche alors en réel

| Écran | Mode démo (fichier unique) | Mode API réel |
|---|---|---|
| Dashboards Analyst/Risk/MySOC | Jeu du redesign | Jeu du redesign **+** `GET /api/soc/summary` exposé au contexte (adapter branché sur les vues = étape frontend suivante, payload déjà au format des widgets) |
| Alarms (workbench) | Alertes du jeu | **Incidents réels** (`GET /incidents`, mapping automatique) |
| Cases | Cas du jeu | Cas du jeu (persistance API = étape suivante) |
| Pages plateforme | Captures démo | **API réelle** (inchangé depuis le début) |
| Rapport OSCAL | Désactivé | Téléchargeable (boutons Rapports) |

## 4. Vérification de bout en bout (checklist)

```bash
# 1. Santé + chaîne
curl -s localhost:4000/api/health | jq .auditChain

# 2. Webhook Suricata simulé (secret) → incident créé ou dédupliqué
curl -s -X POST localhost:4000/api/webhooks/suricata \
  -H 'content-type: application/json' -H "x-webhook-secret: $WEBHOOK_SECRET" \
  -d '{"event_type":"alert","src_ip":"10.0.0.5","dest_ip":"10.0.0.9",
       "alert":{"signature":"test-cablage","severity":2}}' | jq .

# 3. OpenVAS → POA&M
curl -s -X POST localhost:4000/api/webhooks/openvas \
  -H 'content-type: application/json' -H "x-webhook-secret: $WEBHOOK_SECRET" \
  -d '{"findings":[{"host":"10.0.0.21","name":"test","cvss":9.0}]}' | jq .

# 4. Agrégat SOC + OSCAL (JWT analyste requis)
curl -s localhost:4000/api/soc/summary | jq .totals
curl -s 'localhost:4000/api/reports/oscal?kind=ssp' | head -c 300

# 5. Chaîne d'audit : les ingestions y sont (webhook.*, ai.triage, iris.sync…)
```

## 5. Ordre de déploiement conseillé

1. **API réelle + UI** (nginx/compose par défaut) — les pages plateforme
   sont déjà réelles ; basculer le frontend hors démo (`VITE_DEMO=0`).
2. **Ollama** (profil `ai`, `AI_PROVIDER=ollama`) — `pull` du modèle.
3. **Collecteurs pull** Suricata eve + Wazuh (zéro changement capteur,
   gain immédiat dans Incidents/Trafic).
4. **Webhooks** (remplace/complète le pull) + **OpenVAS worker**.
5. **IRIS + Shuffle** (sync sortante + workflows), puis **Velociraptor**
   fin de flow, enfin le client gRPC à la demande.
6. **Adapter frontend** des 3 dashboards sur `/api/soc/summary`
   (payload déjà prêt) et persistance des Cases.

## Dépannage express

| Symptôme | Cause probable |
|---|---|
| Webhook → `503 WEBHOOKS_DISABLED` | `WEBHOOKS_ENABLED=false` |
| Webhook → `401` | secret/signature : `x-defense-signature: sha256=<hmac(canonicalJson)>` ou mauvais `WEBHOOK_SECRET` |
| Collecteur eve silencieux | `SURICATA_EVE_PATH` illisible par l'API ; vérifier les logs `collectors` |
| Polling Wazuh muet | indexeur injoignable ou `WAZUH_ALERTS_MIN_LEVEL` trop haut |
| IA toujours `local-rules` | `AI_PROVIDER` ou `OLLAMA_BASE_URL` faux ; Ollama doit écouter (loopback = même hôte/conteneur réseau) |
| IRIS jamais synchronisé | `IRIS_API_URL`/`IRIS_API_KEY` vides ; échecs tracés `iris.sync.failed` dans l'audit |

## Addendum v2.5.0 — télémétrie détaillée

Ingestion Suricata/tshark/FIPS (`network_alarms`), collecte Velociraptor à
la demande (MFA + dry-run), shipper eve HMAC (systemd + profil Docker
`sensor`), workflow Shuffle, adaptateur Ollama unifié `POST /api/ai/analyze`
et bundle OSCAL : voir **`docs/TELEMETRY-INGESTION.md`** (+ fichiers sous
`infra/suricata/` et `infra/shuffle/`).
