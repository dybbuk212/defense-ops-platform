# Télémétrie réseau, Velociraptor à la demande, IA locale et OSCAL bundle (v2.5.0)

Complément de `docs/WIRING-REAL-DATA.md` et `docs/STACK-SELFHOSTED.md`.
Tout ce qui suit est **read-first, humain-approuvé** : les capteurs
écrivent dans l'API, l'API journalise dans la chaîne HMAC, et aucune
action d'infrastructure (collecte réelle, isolation) ne part sans
analyste MFA + justification ≥ 15 caractères + dry-run explicite.

## Vue d'ensemble

| Producteur | Endpoint | Consommateur |
|---|---|---|
| Shipper eve HMAC (`infra/suricata/`) | `POST /api/traffic/webhooks/suricata` | `network_alarms` + incidents (vue Trafic/webShark, Alarmes) |
| Shipper / Shuffle / collecteur eve | `POST /api/webhooks/suricata` (alias historique) | même ingestion, même déduplication |
| Collecteur `eve.json` (pull) | interne (ordonnanceur) | même ingestion (alertes + TLS) |
| Analyste (UI Trafic) | `POST /api/traffic/forensics/collect` | Velociraptor (lecture seule) → `forensic_artifacts` |
| UI Trafic | `GET /api/traffic/alarms` | tableau FIPS/webShark temps réel |
| Assistant IA / API | `POST /api/ai/analyze` | Ollama local ou repli `local-rules` |
| Rapports | `GET /api/reports/oscal?kind=bundle`, `POST /api/reports/generate` (`format=oscal`) | bundle SSP+POA&M JSON 1.1.3 |

## 1. Migration 005 — `network_alarms` + `forensic_artifacts`

`npm run migrate` (socle `up` : les tables sont créées avant le marqueur
`-- DOWN`). Adaptations vs brouillon d'origine, imposées par le schéma
existant : `incidents.id` est en **text** (`INC-2026-0001`),
`users.id` est un **serial integer** — les FK sont donc typées en
conséquence. Aucun `.pcap` en base : seuls le SHA-256 et la référence
de stockage (vault de l'enclave, `pcap_path`) sont persistés.

## 2. Flux Suricata + tshark + FIPS

Les trois entrées convergent dans `ingestSuricataTelemetryEvent`
(`backend/src/modules/traffic/telemetry-ingestion.service.ts`) :

1. **Classification** (`classifySuricataTelemetry`, pure et testée) :
   sévérité = celle de l'alerte, sinon 1 si TLS non-FIPS, sinon 3 ;
   catégorie = celle de l'alerte, sinon
   `CMMC-SC.L2-3.13.11 Non-FIPS Cipher Detected`.
2. **Stockage** : tout événement « alerte » ou TLS non-FIPS devient une
   ligne `network_alarms`. Un handshake TLS **conforme sans alerte n'est
   pas stocké** (anti-flood — un TLS sain n'est pas un événement).
3. **Escalade** (sévérité 1 **ou** non-FIPS) :
   - alerte → pipeline historique `ingestAlert` (déduplication 24 h
     titre+hôte, `traffic_events`, triage IA rédigé, synchro IRIS/Shuffle) ;
   - TLS non-FIPS seul → incident `critical` dédupliqué, contrôle
     `SC.L2-3.13.11` dans le résumé (la table `incidents` n'a pas de
     colonne `nist_control`).
4. **Audit** `telemetry.alarm.ingested` (après écriture, hors transaction).

**Suites FIPS approuvées** (mêmes listes backend ↔ shipper) :
`TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256`,
`TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`,
`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`,
`TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`,
`TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`.
Les alias OpenSSL (`TLS13-AES256-GCM-SHA384`…) sont normalisés vers les
noms IANA d'eve.json. ChaCha/non-ECDHE = non-FIPS au sens de cette liste.

### Signature HMAC (point d'attention)

Le backend vérifie `HMAC-SHA256(canonicalJson(body))` — JSON canonique
**clés triées récursivement, séparateurs compacts**
(`services/crypto.service.ts`). Avec Python :

```bash
python3 - <<'PY'
import hashlib, hmac, json
evt = {"event_type":"tls","src_ip":"10.0.0.5","dest_ip":"10.0.0.9","dest_port":443,
       "tls":{"version":"TLS 1.2","cipher":"TLS_RSA_WITH_AES_256_GCM_SHA384"}}
raw = json.dumps(evt, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
print(raw.decode())
print(hmac.new(b"VOTRE_SECRET", raw, hashlib.sha256).hexdigest())
PY
curl -si -X POST http://127.0.0.1:4000/api/traffic/webhooks/suricata \
  -H 'Content-Type: application/json' \
  -H "X-Defense-Signature: sha256=$SIG" -d "$RAW"   # → 201 + incident créé
```

Signer le corps « tel quel » (ordre d'insertion) donne un `401` : c'est
le piège classique, le shipper et le workflow Shuffle livrés signent
déjà la forme canonique.

### Capteur : systemd ou Docker

- **systemd** : `infra/suricata/eve-hmac-shipper.service` +
  `eve-shipper.env.example` (secret `openssl rand -hex 32`, identique au
  `WEBHOOK_SECRET` de l'API, `WEBHOOKS_ENABLED=true` requis). Utilisateur
  dédié `suricata-shipper`, `CAP_NET_RAW` seul pour tshark, vault `.pcap`
  en écriture seule-append via `ReadWritePaths`.
- **Docker** : `docker compose --profile sensor up -d` — Suricata
  (`network_mode: host`, `NET_RAW/NET_ADMIN`, épingler l'image + monter
  votre `suricata.yaml`) → volume `suricata-logs` → `eve-shipper`
  (build `infra/suricata/Dockerfile`) → API. Interface configurable via
  `SURICATA_INTERFACE`.

Le shipper filtre côté capteur (alertes + TLS non-FIPS), capture 15 s de
pcap scopée au couple d'hôtes sur sévérité 1/non-FIPS (SHA-256 joint en
`pcap_metadata` + `evidence_sha256`), réessaie la livraison 3 fois et
gère la rotation d'eve.json.

### Shuffle (optionnel, enrichissement IA avant ingestion)

`infra/shuffle/suricata-to-defensecompliance.json` (+ `README.md` dans le
dossier) : webhook → triage Ollama strict-JSON → signature canonique →
même endpoint. Le triage est fusionné dans `raw_metadata` (redacté côté
backend) ; Shuffle reste optionnel — le shipper direct suffit pour les
alertes + preuve pcap.

## 3. Velociraptor à la demande (`POST /api/traffic/forensics/collect`)

- Permission `incidents:write` ⇒ **MFA obligatoire** (403 `MFA_REQUIRED`
  sinon) ; rôle `operator` ou `admin`.
- Body : `incidentId` (`INC-AAAA-NNNN`), `clientId`, `hostname`,
  `artifactName` (liste fermée : `Windows.System.Pslist`,
  `Windows.Network.NetstatEnriched`, `Windows.Sysinternals.SysmonLog`),
  `justification` (≥ 15 caractères), `armLive` optionnel.
- **Dry-run par défaut** : tant que `DEPLOY_DRY_RUN=true`, la collecte est
  toujours simulée (aucun appel réseau), ligne `forensic_artifacts`
  `status='dry_run'`, flow `dryrun-vr-<uuid>`, audit
  `velociraptor.collect.dry_run`. Armement réel = `DEPLOY_DRY_RUN=false`
  **et** `armLive=true`.
- **Passerelle** : l'API native Velociraptor est gRPC/mTLS (port 8001),
  pas du HTTP JSON. `VELOCIRAPTOR_API_URL`/`VELOCIRAPTOR_API_TOKEN`
  désignent donc la passerelle HTTP **interne à l'enclave** (reverse
  proxy/pont gRPC→REST déployé par vos soins) exposant
  `POST /api/v1/CollectArtifact` `{"client_id","artifacts":[…],"urgent":true}`
  → `{"flow_id": …}`. Sans token configuré : `503 VELOCIRAPTOR_NOT_CONFIGURED`
  explicite (jamais d'appel deviné). Historique :
  `GET /api/traffic/forensics?incidentId=…`.

```bash
curl -X POST http://127.0.0.1:4000/api/traffic/forensics/collect \
  -H "Authorization: Bearer $JETON_ANALYSTE" -H 'Content-Type: application/json' \
  -d '{"incidentId":"INC-2026-0001","clientId":"C.0123","hostname":"POSTE-01",
       "artifactName":"Windows.System.Pslist",
       "justification":"Collecte processus suite alerte C2 — validation SOC"}'
# → {"status":"dry_run","flowId":"dryrun-vr-…", …} tant que DEPLOY_DRY_RUN=true
```

La quarantaine reste le workflow pfSense réversible existant
(MFA + justification + rollback borné) — Velociraptor ne confine rien.

## 4. Adaptateur IA local unifié (`POST /api/ai/analyze`)

`backend/src/modules/ai/ollama-adapter.ts` — `triage_alarm` |
`explain_control` | `draft_poam` → JSON strict
`{provider, model, controlId, objectiveId, summary, remediationGuidance,
promptSha256, responseSha256, caveats}`.

- Contexte **redacté avant envoi** (chemins Windows/Unix — formes
  échappées JSON incluses — e-mails, comptes `DOMAINE\user`, jetons),
  plafond 6000 caractères ; sorties filtrées (garde-fous `ai.service` +
  motifs d'exécution : `curl … | bash`, `powershell -enc`…) ;
  prompt/réponse hachés SHA-256 dans la chaîne d'audit.
- Ollama injoignable ou sortie rejetée → **repli `local-rules`**
  déterministe, cause journalisée (`ai.inference.fallback`). Actif
  uniquement si `AI_PROVIDER=ollama` (ou URL injectée en test).
- **Garde production** : si `AI_PROVIDER=ollama`, `OLLAMA_BASE_URL` doit
  être interne (loopback, RFC 1918, service Docker) — sinon
  `productionSafetyIssues()` bloque le démarrage (`/api/health` le
  remonte). Aucun contexte, même redacté, ne sort vers un endpoint public.
- Modèles conseillés : 16–24 Go VRAM → `qwen2.5:14b` / `phi4:14b` ;
  48 Go+ → `qwen2.5:32b`.
- Le triage automatique des webhooks (`triageSecurityEvent`, v2.3.0)
  reste inchangé ; l'adaptateur est l'API unifiée à la demande.

## 5. OSCAL bundle

- `GET /api/reports/oscal?kind=bundle` → `oscal-bundle.json` :
  `{format:"oscal-1.1.3-json", generatedAt, systemSecurityPlan, poamDocument}`
  (journalisé `reports.oscal.export`, permission `reports:read`).
- `POST /api/reports/generate` avec `{"format":"oscal"}` → même bundle en
  réponse JSON directe (les formats `md/html/csv/pdf` sont inchangés).
- Les UUID restent **déterministes** (v2.3.0) : régénérer = mêmes IDs,
  diffs propres dans vos dépôts. Le bundle est un conteneur de
  téléchargement ; validez les documents extraits :

```bash
curl -H "Authorization: Bearer $JETON" 'http://127.0.0.1:4000/api/reports/oscal?kind=bundle' -o bundle.json
jq .systemSecurityPlan bundle.json > ssp.json
jq .poamDocument bundle.json > poam.json
oscal-cli ssp validate ssp.json
oscal-cli poam validate poam.json
```

## 6. Checklist & dépannage

1. `npm run migrate` (005) → relancer l'API.
2. `.env` : `WEBHOOKS_ENABLED=true`, `WEBHOOK_SECRET=$(openssl rand -hex 32)`,
   `AI_PROVIDER=ollama` (+ `OLLAMA_BASE_URL` interne), restart.
3. Capteur : systemd shipper **ou** `docker compose --profile sensor up -d`
   (+ `soar`/`ai` si Shuffle/Ollama conteneurisés).
4. Forensique réelle : passerelle Velociraptor interne +
   `VELOCIRAPTOR_API_TOKEN`, puis seulement `DEPLOY_DRY_RUN=false`.

| Symptôme | Cause probable |
|---|---|
| `503 WEBHOOKS_DISABLED` | `WEBHOOKS_ENABLED=false` côté API |
| `401 WEBHOOK_UNAUTHORIZED` | signature sur corps non canonique (ordre des clés) ou mauvais secret — voir §2 |
| `GET /alarms` vide alors que Suricata émet | seuls les TLS conformes sans alerte sont émis → filtrés des deux côtés (voulu) |
| `POST …/forensics/collect` → `403 MFA_REQUIRED` | jeton d'un compte sans MFA activée |
| `503 VELOCIRAPTOR_NOT_CONFIGURED` | token passerelle absent (dry-run toujours possible) |
| IA toujours `local-rules` | `AI_PROVIDER≠ollama`, Ollama injoignable, ou URL externe refusée en production |
| Incident TLS « en double » refusé | déduplication 24 h titre+hôte (voulu) — l'alarme, elle, est toujours stockée |

> Statut d'exécution honnête : migration et flux bout-en-bout contre
> PostgreSQL/Velociraptor/Ollama/tshark réels n'ont pas été exécutés dans
> l'environnement de build (aucune infra cible attachée) — ils sont
> couverts par les tests unitaires (classification, redaction,
> garde-fous, repli, payloads) et les dry-runs par défaut. Voir
> `docs/VERIFICATION.md`.


## Fin de collecte (v2.6.0)

- `POST /api/traffic/forensics/result` (incidents:write) : callback de fin —
  `{ flowId, status: completed|failed, resultSummary?, sha256Digest? }`.
  Le résumé est redacté (`redactPii`) avant stockage dans
  `forensic_artifacts.result_summary`, l'empreinte SHA-256 rattachée,
  journal d'audit `velociraptor.collect.result`. Flow inconnu → 404.
- `POST /api/traffic/forensics/refresh` (incidents:write) : polling à la
  demande de la passerelle (`GET /api/v1/FlowStatus`, lecture seule) ;
  si le flow est terminé/échoué, le résultat est persisté (même chemin).
- `clientId` validé au format `C.<16 hex>` (422 sinon), `hostname` borné
  à 255 caractères ; le jeton passerelle placeholder (`change-me…`) est
  rejeté — la collecte réelle répond alors 503 au lieu d'envoyer un Bearer
  factice.
