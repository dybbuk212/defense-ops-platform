# Namespaces KV requis

| Namespace | Worker | Clé | TTL | Contenu |
|---|---|---|---|---|
| `RATE_LIMIT` | ai-gateway | `rl:<sha256(ip)>:<minute>` | 120 s | compteur d'appels |
| `CACHE` | wazuh-proxy | `wazuh:<chemin>` | 5–300 s | réponses d'API Wazuh |
| `wazuh:token` | wazuh-proxy | — | 780 s | jeton JWT du manager |
| `MANIFEST` | ota-distributor | `latest:<canal>` | — | manifeste du dernier paquet |

```bash
wrangler kv namespace create RATE_LIMIT
wrangler kv namespace create CACHE
wrangler kv namespace create MANIFEST
# puis reporter chaque `id` dans le wrangler.toml du worker concerné
```

Aucune donnée sensible : les jetons Wazuh stockés sont éphémères (13 min) et
révoqués par le manager à expiration.
