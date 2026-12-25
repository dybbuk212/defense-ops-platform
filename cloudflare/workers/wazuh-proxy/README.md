# Worker `wazuh-proxy`

Expose un **sous-ensemble en lecture seule** de l'API Wazuh pour l'astreinte,
sans exposer le manager sur Internet.

## Liste blanche de chemins

`/agents`, `/agents/{id}`, `/manager/info`, `/manager/status`, `/syscollector…`
Toute autre route → `403 PATH_NOT_ALLOWED`. Seule mutation autorisée :
`POST /agents/{id}/restart` (jeton de service requis, MFA côté backend).

## Cache

`CACHE` KV, TTL 5–300 s (`CACHE_TTL_SECONDS`). Le jeton Wazuh est mis en cache
séparément pendant 13 minutes (durée réelle 15 min) pour éviter une
authentification par requête.

## Déploiement

```bash
wrangler kv namespace create CACHE
wrangler secret put CF_SERVICE_TOKEN
wrangler secret put WAZUH_API_USER
wrangler secret put WAZUH_API_PASSWORD
wrangler deploy
```

## Limites connues

* Le worker suppose que le manager Wazuh est joignable depuis Cloudflare
  (tunnel Cloudflare ou IP publique filtrée). Ce montage réseau n'est pas fourni ici.
* Les certificats auto-signés du lab ne sont pas acceptés par `fetch` : utilisez
  un certificat valide ou un tunnel qui termine le TLS.
