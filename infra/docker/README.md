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

## Pile enclave complète (instance unique par enclave)

`docker-compose.enclave.yml` démarre d'un bloc PostgreSQL 17, l'API, l'UI,
Ollama (réseau interne uniquement), Suricata + shipper eve HMAC et
Velociraptor, avec API/UI publiées en loopback seulement :

```bash
bash tools/bootstrap-enclave.sh     # .env + secrets chmod 600, migrate+seed, up
bash tools/verify-live-enclave.sh   # preuves live (santé, HMAC, Ollama, OSCAL)
```

Points d'attention propres à cette pile : les migrations tournent **avant**
le premier démarrage de l'API (le bootstrap s'en charge) ; Velociraptor
exige la passerelle HTTP interne de l'enclave pour la collecte réelle
(gRPC natif ≠ HTTP JSON — sans elle, dry-run seul, documenté dans le
compose) ; `SURICATA_INTERFACE` choisit la sonde Suricata sur l'hôte.
Réserves détaillées en tête de `docker-compose.enclave.yml`.
