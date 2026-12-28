# Cloudflare Workers Builds — réglages pour ce dépôt (2.0.8)

Le dépôt est un monorepo **npm workspaces** (un seul `package-lock.json` à la
racine). Workers Builds exécute son propre `npm ci`/`npm clean-install` dans
le **Root directory** choisi avant la commande de build : ce `npm ci` installe
tout l'arbre (backend, frontend, workers) parce que les workspaces sont
déclarés dans le `package.json` racine. C'est ce qui manquait en 2.0.4
(lockfile racine zombie sans workspaces → `tsc` introuvable au build).

Pré-requis runtime : **Node >= 22.19** (wrangler 4) — `.nvmrc` à la racine.

## Projet racine (build complet backend + frontend)

| Réglage | Valeur |
|---|---|
| Root directory | `/` (racine du dépôt) — **ne pas changer** |
| Build command | `npm run build` (défaut, suffit) |
| Deploy command | selon la cible : voir ci-dessous |

Le `npm ci` automatique des Workers Builds suffit ; la longue commande
`npm ci --prefix backend && npm ci --prefix frontend && npm run build`
n'est plus nécessaire.

Cibles possibles pour ce projet racine :

- **Worker racine (depuis 2.0.8)** : le `wrangler.toml` racine déclare le
  worker `defense-ops-platform` en assets statiques sur `frontend/dist`
  (fallback SPA pour les deep links React Router). Build command
  `npm run build` puis Deploy command `npx wrangler deploy` (les défauts
  Workers Builds) suffisent : le build compile le frontend, le
  déploiement publie le SPA. Sans ce fichier, Wrangler 4 refuse de
  deviner quel worker du workspace déployer depuis la racine (« application
  detection logic has been run in the root of a workspace »). Le backend
  Express ne se déploie **pas** sur Workers : il tourne sur son serveur
  Node (Docker/VM), voir `DEPLOYMENT.md` — tant que l'API n'est pas
  rattachée à ce worker (domaine custom / proxy, chantier « connexion »),
  celui-ci sert uniquement l'UI — et, sur l'hôte `*.workers.dev`, le frontend
  y démarre automatiquement en mode démo lecture seule (connexion directe,
  `demo@local`) ; `VITE_DEMO=0` au build force le mode réel.
- **Pages (frontend statique)** : alternative possible — Build command
  `npm run build:web`, dossier de sortie `frontend/dist`, Deploy command
  vide (Pages publie le dossier).

## Un projet par Worker (recommandé pour les 3 workers)

Un projet Workers Builds par worker, avec sa racine propre :

| Worker | Root directory | Build command | Deploy command |
|---|---|---|---|
| `defense-ai-gateway` | `cloudflare/workers/ai-gateway` | `npm run build` (= typecheck) | `npx wrangler deploy` |
| `defense-wazuh-proxy` | `cloudflare/workers/wazuh-proxy` | `npm run build` (= typecheck) | `npx wrangler deploy` |
| `defense-ota-distributor` | `cloudflare/workers/ota-distributor` | `npm run build` (= typecheck) | `npx wrangler deploy` |

Le `npm ci` automatique dans un sous-dossier membre résout le lockfile de la
racine du workspace (vérifié : `npm ci --dry-run` depuis
`cloudflare/workers/ai-gateway` → OK). `wrangler` est épinglé dans chaque
worker (`^4.177.0`) et à la racine : pas de téléchargement `npx` non épinglé.

Variables/secrets par worker : voir le `wrangler.toml` de chaque worker
(`CF_SERVICE_TOKEN`, etc.). Remplacer les `REMPLACER_PAR_ID_KV` par les vrais
IDs KV avant le premier déploiement.

## Vérification locale (même enchaînement que Workers Builds)

```bash
nvm use            # Node 22 (.nvmrc)
npm ci
npm run build      # backend (tsc) + frontend (vite)
npm run build -w @defensecompliance/worker-ai-gateway   # typecheck worker
npx wrangler --version   # 4.177.0, résolu depuis le lockfile
```
