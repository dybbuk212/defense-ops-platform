# Cloudflare — commandes à lancer + variables à coller (2.0.6)

Tout se fait en CLI depuis la racine du dépôt, Node ≥ 22.19 (`nvm use`).
Les 3 workers : `defense-ai-gateway`, `defense-wazuh-proxy`,
`defense-ota-distributor`. Les URLs `*.workers.dev` exactes s'affichent à la
fin de chaque `wrangler deploy` — c'est là qu'on les copie.

## 0. Préparation

```bash
nvm use                 # ou/.nvmrc : Node 22
npm ci                  # racine (workspaces) — wrangler 4.177.0 du lockfile
npx wrangler login      # navigateur : autoriser l'accès au compte
npx wrangler whoami     # doit afficher votre compte + Account ID (à noter)
```

Un seul jeton partagé backend ↔ workers, généré une fois et réutilisé
partout (même valeur dans les 3 workers **et** dans le `.env` du backend) :

```bash
export CF_SERVICE_TOKEN=$(openssl rand -hex 32)   # 64 caractères hex
export RATE_LIMIT_SALT=$(openssl rand -hex 32)    # sel du limiteur ai-gateway
echo $CF_SERVICE_TOKEN   # gardez ce shell ouvert pour la suite !
```

## 1. ai-gateway (KV `RATE_LIMIT` + Workers AI)

```bash
cd cloudflare/workers/ai-gateway
npx wrangler kv namespace create RATE_LIMIT
# → copier l'"id" affiché dans wrangler.toml, remplacer REMPLACER_PAR_ID_KV
printf '%s' "$CF_SERVICE_TOKEN" | npx wrangler secret put CF_SERVICE_TOKEN
printf '%s' "$RATE_LIMIT_SALT"  | npx wrangler secret put RATE_LIMIT_SALT
npx wrangler deploy
curl https://defense-ai-gateway.<sous-domaine>.workers.dev/health
cd ../../..
```

## 2. wazuh-proxy (KV `CACHE` + manager Wazuh)

Avant : dans `wrangler.toml`, mettre la vraie URL du manager dans
`[vars] WAZUH_API_URL` (défaut actuel : `https://10.0.0.10:55000`).

```bash
cd cloudflare/workers/wazuh-proxy
npx wrangler kv namespace create CACHE
# → copier l'"id" dans wrangler.toml (remplace REMPLACER_PAR_ID_KV)
printf '%s' "$CF_SERVICE_TOKEN" | npx wrangler secret put CF_SERVICE_TOKEN
npx wrangler secret put WAZUH_API_USER       # saisir l'utilisateur API Wazuh (lecture seule + readonly)
npx wrangler secret put WAZUH_API_PASSWORD   # saisir son mot de passe
npx wrangler deploy
curl https://defense-wazuh-proxy.<sous-domaine>.workers.dev/health
cd ../../..
```

## 3. ota-distributor (KV `MANIFEST` + bucket R2 + clé publique Ed25519)

La clé publique correspond à la clé privée de signature du backend
(`OTA_SIGNING_KEY_PEM`, défaut `./keys/ota-signing.pem`). Si elle n'existe
pas encore, la générer d'abord (commande ci-dessous, une seule fois).

```bash
# (une fois) paire de clés Ed25519 du backend, si keys/ota-signing.pem n'existe pas :
mkdir -p keys
openssl genpkey -algorithm ED25519 -out keys/ota-signing.pem
openssl pkey -in keys/ota-signing.pem -pubout -out keys/ota-public.pem

cd cloudflare/workers/ota-distributor
npx wrangler kv namespace create MANIFEST
# → copier l'"id" dans wrangler.toml (remplace REMPLACER_PAR_ID_KV)
npx wrangler r2 bucket create defense-ota-packages
printf '%s' "$CF_SERVICE_TOKEN" | npx wrangler secret put CF_SERVICE_TOKEN
npx wrangler secret put OTA_PUBLIC_KEY < ../../../keys/ota-public.pem
npx wrangler deploy
curl https://defense-ota-distributor.<sous-domaine>.workers.dev/health
cd ../../..
```

`/health` doit renvoyer `"status": "ok"` (sinon le champ qui manque est nommé
dans la réponse : binding KV/R2 non lié, secret absent…).

## 4. Variables à coller dans le `.env` du backend

Après les 3 déploiements, compléter le `.env` du backend (racine du dépôt,
voir `.env.example` §Cloudflare) :

```dotenv
CF_AI_GATEWAY_URL=https://defense-ai-gateway.<votre-sous-domaine>.workers.dev
CF_WAZUH_PROXY_URL=https://defense-wazuh-proxy.<votre-sous-domaine>.workers.dev
CF_OTA_URL=https://defense-ota-distributor.<votre-sous-domaine>.workers.dev
CF_SERVICE_TOKEN=<même valeur que les 3 workers (64 hex)>
CF_ACCOUNT_ID=<Account ID affiché par wrangler whoami (32 hex)>
OTA_SIGNING_KEY_PEM=./keys/ota-signing.pem
```

⚠️ `CF_SERVICE_TOKEN` doit être **identique** des deux côtés, sinon les
workers répondent `401` (ou `500 WORKER_MISCONFIGURED` si < 32 caractères).

## 5. GitHub — pour le déploiement CI (optionnel) et CodeQL (requis)

**Secrets du déploiement CI**, si vous voulez utiliser le job manuel
« Workers CI → deploy » : *Settings → Environments → `cloudflare`* (+ Add
secret dans cet environnement) :

| Secret | Valeur |
|---|---|
| `CLOUDFLARE_API_TOKEN` | Token API Cloudflare (modèle « Workers Scripts Edit » : *My Profile → API Tokens → Create Token*) |
| `CLOUDFLARE_ACCOUNT_ID` | Account ID (`wrangler whoami`) |

Puis : *Actions → Workers CI → Run workflow* (branche `main`). Le job ne
tourne **jamais** sur simple push (2.0.6).

**CodeQL (action requise dès maintenant)** : tant que le Default setup est
actif, l'analyse avancée est rejetée (« advanced configurations cannot be
processed when the default setup is enabled ») et ses suppressions/config ne
s'appliquent pas. Désactiver : *Settings → Code security and analysis →
Code scanning → bouton ⚙/Configure sur « CodeQL analysis » → sélectionner
« Advanced setup » quand GitHub le propose* (ou désactiver le Default setup
depuis l'onglet *Security* : *Code scanning tools → CodeQL → Disable*).
Relancer ensuite : *Actions → CodeQL → Run workflow*.

## 6. Workers Builds (alternative Git, sans CLI)

Si les projets Cloudflare sont connectés au dépôt Git plutôt qu'à la CLI :
un projet par worker, Root directory `cloudflare/workers/<worker>`,
Build command `npm run build`, Deploy command `npx wrangler deploy`
(détail : `CLOUDFLARE-BUILDS.md`). Les secrets §1–3 et les IDs KV restent
obligatoires dans les deux voies.
