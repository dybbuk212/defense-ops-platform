# Pile 100 % auto-hébergée — connecteurs (v2.3.0)

Onze outils open-source, zéro coût de licence, **aucune dépendance cloud
obligatoire**. L'API Express reste la source de vérité : MFA TOTP, verrou
dry-run et chaîne d'audit HMAC-SHA256 s'appliquent à tout, y compris aux
événements venus des capteurs. Les outils **poussent du JSON** vers les
webhooks ; le LLM (local) ne reçoit que des prompts redactés et n'a
**aucun privilège d'exécution**.

## Topologie (docker-compose, profils)

La pile par défaut (`db`, `api`, `web`, + `webshark` en profil `wireshark`)
est inchangée. Chaque outil est derrière un profil :

```bash
docker compose --profile ai --profile dfir --profile case \
  --profile soar --profile vuln up -d
```

| Profil | Services | Rôle | Ports publiés |
|---|---|---|---|
| `ai` | `ollama` | Inférence locale (Qwen2.5/Phi-4) via `/v1/chat/completions` | `127.0.0.1:11434` (loopback) |
| `dfir` | `velociraptor` | Forensique live Windows ; gRPC loopback pour l'API | `8000` (agents mTLS), `127.0.0.1:8001` (gRPC) |
| `case` | `iris-db`, `iris-redis`, `iris-web` | DFIR-IRIS, cas bi-directionnels | `8011→8000` |
| `soar` | `shuffle-frontend/backend`, `shuffle-db`, `shuffle-es` | Orchestration (webhooks → API/Ollama) | `3001` |
| `vuln` | `gvm-*`, `gvmd`, `ospd-openvas`, `openvas-scanner`, `gsa`, `greenbone-feed-sync` | Greenbone/OpenVAS (POA&M auto) | `9392` (GSA) |
| — (existant) | `webshark` | PCAP navigateur (WASM), profil `wireshark` | `8085` |

Hôte de campus : pfSense CE (Suricata IDS + Unbound) reste **hors
compose**, sur sa propre machine, joignable par l'API via le réseau de
management (VLAN/WireGuard) — ses identifiants vivent dans `.env`
(`PFSENSE_API_*`), jamais en dur. Même logique pour les agents Windows
(DSC + Sysmon + Wazuh déjà épinglés) : le déploiement reste dry-run par
défaut et exige MFA + justification.

> Les services `iris-web`, `shuffle-*` et Greenbone sont des
> **échafaudages calqués sur les composes amont** (IRIS se construit
> depuis le dépôt ; Greenbone partage un socket Redis et des volumes de
> feed ; Shuffle a ses propres variables) : épinglez les versions et
> alignez les variables sur la documentation de chaque projet avant le
> premier `up`. Rien n'est démarré par défaut.

## Activation

```env
# .env
AI_PROVIDER=ollama            # cloudflare | ollama | local
OLLAMA_BASE_URL=http://127.0.0.1:11434   # ou http://ollama:11434 en compose
OLLAMA_MODEL=qwen2.5:14b      # qwen2.5:32b / phi4 selon le GPU
WEBHOOKS_ENABLED=true
WEBHOOK_SECRET=<secret long et aléatoire>
```

En production, un `WEBHOOK_SECRET` encore à sa valeur de démonstration
bloque le démarrage (`productionSafetyIssues`).

## Webhooks capteurs — `POST /api/webhooks/*`

Montés **avant** l'auth JWT analyste, authentifiés par :

1. `x-defense-signature: sha256=<hmac hex>` sur le JSON canonique du corps
   (recommandé), ou
2. `x-webhook-secret: <WEBHOOK_SECRET>` (outils simples).

Sans en-tête d'origine navigateur, ils passent le garde-fou CSRF existant.
Désactivés par défaut (`WEBHOOKS_ENABLED=false` → HTTP 503 explicite).

| Endpoint | Producteur | Effet (tables existantes) |
|---|---|---|
| `/suricata` | Suricata `eve.json` (forward) | Incident (dédupliqué 24 h même titre+hôte) + ligne `traffic_events` + événement preuve si `evidence_sha256` (pcap tshark) |
| `/wazuh` | Wazuh Manager (hook) | Incident dédupliqué, MITRE filtré `T####[.###]` |
| `/velociraptor` | Velociraptor (flow terminé) | Événement `evidence` sur l'incident de l'hôte (ou journal d'audit seul si aucun incident ouvert) |
| `/openvas` | OpenVAS/gvm → JSON | POA&M `POAM-VULN-<hash>` pour chaque finding **CVSS ≥ 7.0** (ou sévérité déclarée High/Critical), anti-doublon par `ON CONFLICT` |

Exemples :

```bash
# Suricata (eve.json) — severity 1 = critique côté Suricata
curl -X POST localhost:4000/api/webhooks/suricata \
  -H 'content-type: application/json' \
  -H "x-defense-signature: sha256=$(node -e "const c=require('crypto');...")"\
  -d '{"event_type":"alert","src_ip":"10.0.0.5","dest_ip":"10.0.0.9","proto":"TCP",
       "evidence_sha256":"<sha256 du pcap tshark>",
       "alert":{"signature":"ET C2 Beacon","severity":1,"category":"C2"}}'

# OpenVAS (converti par un worker python-gvm léger)
curl -X POST localhost:4000/api/webhooks/openvas -H 'x-webhook-secret: …' \
  -d '{"findings":[{"host":"10.0.0.21","name":"OpenSSH < 9.8","cve":"CVE-2024-6387","cvss":8.1,"port":22}]}'
```

Chaque ingestion écrit dans la chaîne d'audit (`webhook.*`, `ai.triage`…).

## IA locale et triage (Logique B)

- Assistant (`/admin-ai`) : `AI_PROVIDER=ollama` appelle
  `POST {OLLAMA_BASE_URL}/v1/chat/completions` (format OpenAI), mêmes
  garde-fous entrée/sortie, contexte = agrégats uniquement, question
  **redactée** (e-mails, `DOMAINE\user`, jetons) avant envoi. Repli
  automatique sur le moteur de règles local si Ollama est injoignable ;
  `provider` dans la réponse dit toujours qui a répondu.
- Triage automatique des alertes webhook : sortie **JSON stricte**
  (`control` NIST SP 800-171A au format `SI.L2-3.14.6`, `summary`,
  `containment`), validée et filtrée par les garde-fous, puis ajoutée
  comme événement `ai` à l'incident. Seuls les hachages du prompt et de la
  réponse sont journalisés. **Aucune action n'est exécutée** : le
  confinement reste un geste analyste (MFA TOTP + justification ≥ 15 car.,
  forensique Velociraptor d'abord, alias pfSense borné ≤ 3600 s +
  sinkhole Unbound — mécanisme déjà en place dans `traffic`/`dns`).

## OSCAL C3PAO (Logique A, sortie)

Page **Rapports** → carte « OSCAL » : `ssp.json`, `poam.json`,
`assessment-results.json` (OSCAL 1.1.3) générés depuis la base
(contrôles + résultats du dernier run, POA&M), UUID déterministes.
Endpoint : `GET /api/reports/oscal?kind=ssp|poam|assessment-results`.

Validation externe recommandée avant transmission à l'assesseur :

```bash
oscal-cli validate ssp.json          # NIST oscal-cli
# ou Compliance Trestle :
trestle validate -f ssp.json
```

## Ce qui n'est pas (encore) branché

- Client gRPC Velociraptor dans l'API : l'ingestion se fait par webhook
  de fin de flow ; l'appel gRPC direct (collecte à la demande) est l'étape
  suivante, derrière la même porte MFA/justification que l'isolation.
- Workflows Shuffle et cas DFIR-IRIS : les conteneurs sont fournis ; les
  workflows (Suricata → tshark → Ollama → IRIS → `POST /api/incidents`)
  se construisent dans l'UI Shuffle en pointant sur les webhooks ci-dessus.
- Agrégation des 3 dashboards SOC sur données réelles : les écrans
  redesign utilisent encore leur jeu intégré ; les webhooks alimentent
  déjà incidents/trafic/POA&M réels consommés par les pages plateforme.
