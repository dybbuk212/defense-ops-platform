# Docker

```bash
cp ../.env.example ../.env      # puis remplir les secrets
docker compose -f docker-compose.yml up -d --build
docker compose exec api node dist/database/migrate.js up
docker compose exec api node dist/database/migrate.js seed
curl -s localhost:8080/api/health | jq
```

## Points d'attention

* `POSTGRES_PASSWORD` est obligatoire : compose refuse de démarrer sans lui.
* Le conteneur `api` tourne avec l'UID 10001 (non privilégié).
* Les rapports sont persistés dans le volume `reports`, les clés de signature
  sont montées en lecture seule depuis `keys/`.
* Si vous changez `AUDIT_HMAC_KEY` après le premier démarrage, **la chaîne
  d'audit existante devient invérifiable** : c'est voulu, mais cela signifie
  qu'il faut l'annoncer dans le journal de changement.
