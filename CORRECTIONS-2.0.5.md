# Corrections 2.0.5 — Dependabot + CodeQL + build Cloudflare (2026-12-28)

## Pourquoi les alertes étaient encore ouvertes

Les corrections « code » de 2.0.4 étaient réelles, mais deux éléments
d'infrastructure les rendaient invisibles :

1. **Lockfile racine zombie** — le `package-lock.json` racine décrivait un
   arbre workspaces disparu du `package.json` racine (`vite@5.4.21`,
   `react-router@6.30.6`, `wrangler@3.65.1`, `undici@5.29.0`,
   `esbuild@0.17.19`, `launch-editor`, `@fastify/busboy`). C'est ce lockfile
   que lisent Dependabot **et** Workers Builds : d'où les 28 alertes et
   l'échec `tsc introuvable` au build.
2. **`.github/` absent** — workflows et config CodeQL vivaient sous
   `infra/github/`, jamais lus par GitHub. Le scan actif (Default setup, sans
   notre config) ne reconnaît pas les sanitiseurs maison.

## Dependabot (28 alertes) → arbre unique workspaces

- `workspaces: ["backend", "frontend", "cloudflare/workers/*"]` à la racine,
  **un seul** `package-lock.json` régénéré, les 5 lockfiles de sous-dossiers
  supprimés. Versions : vite 6.4.6, react-router(-dom) 7.18.8, wrangler
  4.177.0, undici 8.13.1, esbuild 0.25.12/0.28.2 ; `launch-editor` et
  `@fastify/busboy` absents de l'arbre. Plages en `^` (correctifs via
  Dependabot). `npm audit` = **0** (arbre complet, et `--omit=dev`).
- Dev server Vite cantonné à `127.0.0.1` + `fs.deny` explicite (alertes
  vite/launch-editor, dont la critique « network-exposed dev server »).
- `.github/dependabot.yml` : une entrée npm `/` (workspaces) + actions +
  docker.

## CodeQL

| Alerte | Correction |
|---|---|
| `js/path-injection` ×9 (reports, audit) | garde `startsWith(racine+sep)` au point d'usage, en plus de `resolveInsideRoot`/`assertSafeToken` ; commentaire `codeql[js/path-injection]` nommant le sanitiseur maison sur chaque sink |
| `js/sql-injection` LDAP ×2 | base vérifiée `DN_SHAPE` dans `search()`, DN revérifié avant `client.modify` ; commentaire `codeql[js/sql-injection]` |
| `js/sql-injection` POA&M (proactif) | colonnes = littéraux de `set()`, valeurs en `$n` ; commentaire au sink |
| `js/clear-text-logging` ×2 (`server.ts`) | plus aucun champ de `cfg` journalisé : port via `server.address()`, `NODE_ENV` via `process.env` |
| `js/missing-rate-limiting` ×11 | `express-rate-limit` invoqué directement dans chaque routeur (mêmes budgets, login IP+e-mail via `ipKeyGenerator`), handler 429 inchangé, test dédié |
| `js/missing-csrf-middleware` ×1 | exclusion **déjà motivée** dans la config — mais elle ne servait à rien tant que `.github/` n'existait pas ; elle est maintenant au bon endroit, avec `requireSameOrigin` testé |

## Build (Cloudflare Workers Builds)

Le `npm ci` automatique à la racine installe tout le workspace : la commande
`npm ci --prefix backend && npm ci --prefix frontend && npm run build`
n'est plus nécessaire, `npm run build` suffit. Réglages exacts par Worker :
[`docs/CLOUDFLARE-BUILDS.md`](docs/CLOUDFLARE-BUILDS.md). Node unifié 22.19+
(`.nvmrc`), TypeScript 5.9.3 unique, Docker aligné (contextes racine,
`npm ci -w …` vérifié sur manifests seuls).

## Vérifié dans cet environnement (Node 22.24)

| Contrôle | Résultat |
|---|---|
| `npm ci` propre (racine, puis workspace seul) | OK (462 paquets) |
| `npm audit` / `--omit=dev` | **0 vulnérabilité** |
| `npm run typecheck` (backend, frontend, 3 workers) | OK |
| `npm test` | **53/53** (52 existants + limiteur) |
| Intégration (PostgreSQL réel éphémère, migrate+seed) | **11/11** |
| `npm run build` (backend tsc + frontend vite) | OK |
| `node tools/verify-configs.mjs` | OK |
| `wrangler --version` (résolu du lockfile) | 4.177.0 |

## Actions restantes sur GitHub (impossibles depuis le code)

1. Pousser ce projet sur `main` (les alertes se fermeront aux passages
   Dependabot/CodeQL suivants — elles se constatent, ne se déclarent pas).
2. **Désactiver le Default setup CodeQL** (*Settings → Code security → Code
   scanning*) pour laisser la configuration avancée
   (`.github/workflows/codeql.yml`) s'appliquer.
3. Workers Builds : appliquer les réglages de `docs/CLOUDFLARE-BUILDS.md`
   (racine `/` inchangée pour le projet complet ; un projet par Worker avec
   sa racine dédiée).
4. Remplacer les `REMPLACER_PAR_ID_KV` des `wrangler.toml` avant déploiement.

Prochaine étape convenue : unification UX/UI du frontend (2.0.6).
