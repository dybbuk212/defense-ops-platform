# Shuffle — workflow Suricata → Ollama → DefenseCompliance

`suricata-to-defensecompliance.json` décrit le workflow SOAR : le trigger
webhook reçoit l'événement capteur, un appel HTTP local fait trier
l'événement par **Ollama** (JSON strict type
`{control_id, objective_id, risk_summary}`, jamais de commande), puis une
action Python **signe HMAC-SHA256 sur JSON canonique** (clés triées —
même canonicalisation que `crypto.service.ts#canonicalJson` côté backend)
et pousse vers `POST http://api:4000/api/traffic/webhooks/suricata`.

## Import / recréation

Le format d'import JSON varie selon la version de Shuffle : si l'import
direct échoue, recréez le workflow dans l'UI en suivant le plan du fichier
(3 nœuds) :

1. **Trigger WEBHOOK** « Suricata EVE Webhook » ;
2. **HTTP POST** `http://ollama:11434/v1/chat/completions`, modèle
   `qwen2.5:14b`, `temperature: 0`,
   `response_format: {type: json_object}`, messages système/utilisateur
   comme dans le JSON fourni (contenu utilisateur = payload du trigger) ;
3. **Python** : fusionne le triage IA dans l'événement (`ai_triage`),
   canonicalise (`sort_keys=True`, séparateurs compacts), signe avec
   `DEFENSE_WEBHOOK_SECRET`, POST vers
   `http://api:4000/api/traffic/webhooks/suricata` avec l'en-tête
   `X-Defense-Signature: sha256=<hex>`.

## Configuration requise

- `DEFENSE_WEBHOOK_SECRET` dans l'environnement des workers Shuffle
  (identique à `WEBHOOK_SECRET` de l'API ; `openssl rand -hex 32`) ;
- `WEBHOOKS_ENABLED=true` côté API ;
- le réseau Docker `sensor`/`soar` doit joindre les services `api` et
  `ollama` par leurs noms — **ne jamais exposer le trigger Shuffle sur
  Internet** : les événements reçus partent vers le LLM local, ils doivent
  rester dans l'enclave ;
- le triage IA ajouté par Shuffle est stocké dans
  `network_alarms.raw_metadata` (redacté côté backend) ; il n'a aucun
  effet d'exécution — seul un analyste approuve les actions.

## Alternative sans Shuffle

Le shipper `infra/suricata/eve-hmac-shipper.py` poste directement les
alertes signées (avec preuve tshark SHA-256) ; Shuffle n'est utile que
pour l'enrichissement/triage intermédiaire. Les deux chemins convergent
sur le même endpoint et la même déduplication.
