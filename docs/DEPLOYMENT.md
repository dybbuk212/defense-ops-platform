# Déploiement

Deux chemins : **Docker** (recommandé) et **manuel** (lab, sans conteneur).

## 1. Prérequis

| Élément | Version minimale | Vérifié ici |
|---|---|---|
| Node.js | 20.11 (backend/frontend) · 22.19 (workers) | 20.20.2 / 22.19.0 |
| PostgreSQL | 15 | 17.12 |
| Docker + Compose | 24 / v2 | non exécuté |
| PowerShell (postes) | 5.1 | parse vérifié avec 7.4.6 |

## 2. Démarrage Docker

```bash
cp .env.example .env
# éditer .env : POSTGRES_PASSWORD, JWT_SECRET, AUDIT_HMAC_KEY, PFSENSE_API_KEY…
docker compose -f infra/docker/docker-compose.yml up -d --build
docker compose -f infra/docker/docker-compose.yml exec api node dist/database/migrate.js up
ADMIN_EMAIL=admin@exemple.fr ADMIN_PASSWORD='…12 caractères minimum…' \
  docker compose -f infra/docker/docker-compose.yml exec -e ADMIN_EMAIL -e ADMIN_PASSWORD api \
  node dist/database/migrate.js seed
curl -s localhost:8080/api/health | jq
```

Le premier `/api/health` doit renvoyer `"status": "ok"`. S'il renvoie
`degraded`, `configIssues` liste les secrets encore en `change-me`.

## 3. Démarrage manuel (lab)

```bash
createdb defense
npm ci               # racine du dépôt : workspaces backend + frontend + workers (Node >= 22.19)
export DATABASE_URL=postgres://defense:defense@localhost:5432/defense
npm run migrate
npm run seed         # crée l'admin si ADMIN_EMAIL/ADMIN_PASSWORD sont définis
npm run build:api && npm run start -w @defensecompliance/backend

npm run build:web    # VITE_API_TARGET non nécessaire en production (nginx proxifie /api)
# `dist/` contient aussi `ops-console.html` (console d'exploitation statique,
# voir docs/OPS-CONSOLE.md) : servie à https://<hôte>/ops-console.html
```

## 4. Mise en service réseau

1. **TLS** : terminer TLS devant nginx (reverse proxy existant ou Cloudflare).
2. **CSP** : la politique par défaut n'autorise que `'self'` ; si vous ajoutez
   un domaine d'API externe, mettez-le dans `connectSrc` du `helmet`.
3. **pfSense** : installer le paquet `pfSense-pkg-RESTAPI`, créer une clé d'API
   restreinte à `firewall/*` et `services/unbound/*`.
4. **Wazuh** : créer un utilisateur API en lecture seule + `agents:restart`.
5. **WinRM** : *ne pas* activer si vous n'utilisez pas `deploy`. Si vous
   l'activez : HTTPS uniquement (5986), certificat valide, compte de service
   dédié, et `DEPLOY_DRY_RUN=true` jusqu'à validation en lab.

## 5. Cloudflare

```bash
npm ci               # à la racine (workspaces) — ou dans le dossier du worker, npm résout la racine
cd cloudflare/workers/ai-gateway && npx wrangler login
wrangler kv namespace create RATE_LIMIT          # reporter l'id dans wrangler.toml
wrangler secret put CF_SERVICE_TOKEN
wrangler deploy
# idem pour wazuh-proxy (CACHE) et ota-distributor (R2 + MANIFEST + OTA_PUBLIC_KEY)
```

Renseigner ensuite `CF_*_URL` et `CF_SERVICE_TOKEN` dans `.env` du backend.

Pour les projets **Workers Builds** connectés à ce dépôt (réglages exacts
build/deploy et racine par Worker), voir [`CLOUDFLARE-BUILDS.md`](CLOUDFLARE-BUILDS.md).
Commandes CLI pas-à-pas (KV, R2, secrets par worker, variables backend) :
[`CLOUDFLARE-COMMANDS.md`](CLOUDFLARE-COMMANDS.md).

## 6. D1 (périphérie)

```bash
cd cloudflare
wrangler d1 create defense-edge
wrangler d1 migrations apply defense-edge --remote
```

## 7. Vérification post-déploiement

```bash
curl -s localhost:8080/api/health | jq '{status, database, auditChain, dryRun}'
node --test tests/unit/*.test.ts          # dans backend/
npm run test:integration                  # nécessite DATABASE_URL
```

## 8. Mise à jour

```bash
git pull
docker compose -f infra/docker/docker-compose.yml build
docker compose -f infra/docker/docker-compose.yml up -d
docker compose -f infra/docker/docker-compose.yml exec api node dist/database/migrate.js up
```

`migrate.js status` affiche les migrations appliquées **et signale une dérive
de checksum** (fichier modifié après application).

## 9. Ce qui n'a pas été exécuté dans ce dépôt

* `docker compose up` : Docker n'est pas disponible dans l'environnement de
  construction. Les images sont décrites mais non construites.
* `terraform apply` : aucun compte cible.
* `wrangler deploy` : aucun compte Cloudflare.
* Déploiement réel sur un poste Windows (WinRM/MSI/Sysmon) : seul le parse
  PowerShell et les empreintes binaires ont été vérifiés.
