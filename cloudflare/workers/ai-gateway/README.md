# Worker `ai-gateway`

Porte d'entrée unique vers Workers AI. Le backend ne détient aucun jeton
Cloudflare : il présente un `CF_SERVICE_TOKEN` de 32+ octets.

## Routes

| Méthode | Chemin | Auth | Description |
|---|---|---|---|
| GET | `/health` | aucune | état des bindings (`AI`, `RATE_LIMIT`) et présence des secrets |
| POST | `/v1/chat` | Bearer service token | conversation filtrée en entrée et en sortie |

## Réponse de `/v1/chat`

```json
{ "response": "…", "model": "@cf/meta/llama-3-8b-instruct", "usage": { "prompt_tokens": 812, "completion_tokens": 143 } }
```

## Refus explicites

| Code | HTTP | Cause |
|---|---|---|
| `UNAUTHORIZED` | 401 | jeton absent ou incorrect (comparaison à temps constant) |
| `GUARDRAIL_INPUT` | 422 | injection de prompt, demande offensive, message > 4000 caractères |
| `GUARDRAIL_OUTPUT` | 422 | le modèle a produit une commande destructive ou un secret |
| `RATE_LIMIT` | 429 | quota par minute dépassé (KV `RATE_LIMIT`) |
| `AI_UNAVAILABLE` | 503 | Workers AI indisponible (le backend bascule sur son moteur de règles) |

## Déploiement

```bash
npm install
wrangler kv namespace create RATE_LIMIT     # coller l'id dans wrangler.toml
wrangler secret put CF_SERVICE_TOKEN        # openssl rand -hex 32
wrangler secret put RATE_LIMIT_SALT
wrangler deploy
curl https://defense-ai-gateway.<compte>.workers.dev/health
```

## Ce qui n'est pas vérifié ici

Le worker n'a pas été déployé sur un compte Cloudflare réel dans le cadre de
ce dépôt : le code TypeScript compile contre `@cloudflare/workers-types@4.20240725.0`
(`npx tsc --noEmit`), mais l'exécution réelle (bindings AI/KV, quotas) doit être
validée après déploiement.
