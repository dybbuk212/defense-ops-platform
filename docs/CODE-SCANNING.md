# Analyse statique : ce qui a été corrigé, ce qui est justifié

Ce document traite les **25 alertes CodeQL** (`#3` à `#27`) et les **28 alertes
Dependabot** ouvertes sur `main`. Il ne se contente pas de les lister : chaque
catégorie indique la ligne visée, la correction appliquée et le test qui la
couvre — ou, quand le code est déjà correct, le motif enregistré.

> **Ce que ce document ne prouve pas.** Il n'a pas été possible de relire les
> alertes depuis l'API GitHub dans cet environnement (pas de jeton). La
> correspondance se fait donc par **règle** (`js/path-injection`, `js/sql-injection`,
> `js/missing-rate-limiting`, `js/clear-text-logging`, `js/missing-csrf-middleware`)
> et par **fichier**, pas par numéro d'alerte. Après publication, l'état réel se
> lit dans l'onglet *Security* du dépôt : une alerte ne se déclare pas fermée,
> elle se constate fermée.

## 1. Injection de chemin (`js/path-injection`) — 9 alertes

Sinks visés : `reports.controller.ts:42,50`, `reports.service.ts:26,171,172,214,241,244`,
`audit.service.ts:260`.

| Sink | Avant | Après |
|---|---|---|
| Lecture du gabarit Markdown | `readFileSync(join(TEMPLATES, name + '.md'))` | `resolveInsideRoot(TEMPLATES, assertSafeToken(name) + '.md')` |
| Dossier du jour et nom d'export | `join(cfg.REPORTS_DIR, date)` puis `join(dir, base+'.'+format)` | `resolveInsideRoot(cfg.REPORTS_DIR, jour)` puis `resolveInsideRoot(dir, base+'.'+format)` |
| Fichiers du bundle importé | `readFile(join(safeDir, name))` (dossier confiné, fichier non vérifié) | `resolveInsideRoot(safeDir, name)` |
| Téléchargement d'un rapport | déjà confiné (`resolveInsideRoot`) depuis la 2.0.1 | inchangé, couvert par `tests/unit/paths.test.ts` |

Deux barrières, indépendantes l'une de l'autre :

1. `assertSafeToken()` (`backend/src/services/paths.ts`) n'accepte qu'un jeton
   `[a-z0-9][a-z0-9_-]{0,63}` — ni `/`, ni `\`, ni `.`, ni octet NUL, ni `..`.
   Même si une route passait une valeur non validée, le nom de fichier ne peut
   plus être composé.
2. `resolveInsideRoot()` compare avec `path.relative()` (pas `startsWith`, qui
   laissait passer `/var/reports-evil` pour la racine `/var/reports`).

Tests : `tests/unit/guards.test.ts` (jetons refusés : `../ssp`, `a/b`, `ssp.md`,
NUL, 65 caractères) + `tests/unit/paths.test.ts` + le test d'intégration
« téléchargement : refus des chemins hors REPORTS_DIR ».

## 2. Injection LDAP (`js/sql-injection`, `js/ldap-injection`) — 2 alertes

Sinks visés : `ldap.service.ts:83` (helper `search`) et `ldap.service.ts:209`
(`setAccountEnabled`).

La validation existait mais **chez l'appelant** : `listUsers()` nettoyait son
filtre, les autres appels ne le faisaient pas. La validation est déplacée au
**point d'étranglement** : `search()` rejette désormais tout filtre qui n'est
pas un fragment équilibré (`assertSafeFilterFragment`), quel que soit l'appelant.
`setAccountEnabled()` refuse en plus tout DN qui n'a pas la forme d'un DN
(`assertSafeDn`).

Correction annexe trouvée pendant la revue : `safeUnbind()` **s'appelait
elle-même** — la récursion infinie était absorbée par le `catch`, donc la
connexion LDAP n'était jamais fermée (fuite de descripteurs sur chaque appel
AD). Elle appelle maintenant `client.unbind()`.

Limite inchangée : aucune de ces fonctions n'a été exécutée contre un contrôleur
de domaine réel. L'API le signale via `POST /api/ad/probe`.

## 3. Limitation de débit (`js/missing-rate-limiting`) — 11 alertes

Sinks visés : `auth.routes.ts` (7 routes), `audit.routes.ts:16`, `reports.routes.ts:11`, `app.ts:88`.

Un limiteur global existait (`app.use('/api', rateLimit(...), max 600/min)`)
mais **trop large pour servir de preuve** et partagé : toutes les limites
comptaient dans le même seau par IP, si bien que le quota « 10 connexions /
15 min » était consommé par n'importe quel appel d'API. Deux corrections :

- `rateLimit()` accepte un `name` et cloisonne son compteur (`name:ip`), avec purge
  des seaux inactifs au-delà de 10 000 entrées ;
- chaque routeur porte son propre budget : `auth` 60/min (+ `login` 10/15 min),
  `ad` 60, `agents` 120, `ai` 60, `audit` 120, `dashboard` 120, `deploy` 30,
  `dns` 60, `incidents` 120, `ota` 60, `reports` 30, `traffic` 120.

Les budgets serrés ne sont pas décoratifs : `deploy` (30/min) et `reports`
(30/min) bornent les opérations coûteuses (PDF, écriture disque), `ai` (60/min)
borne la dépense LLM.

## 4. Journalisation en clair (`js/clear-text-logging`) — 2 alertes

Sink visé : `server.ts:31` (journal de démarrage).

Le journal de démarrage passait l'objet `cfg.corsOrigins` et des champs de
configuration. Aucun secret n'était dans la charge utile, mais la valeur venait
d'un objet qui **contient** les secrets : la règle est de ne jamais journaliser
un objet de configuration. Désormais seuls des scalaires explicites sont écrits
(`env`, `dryRun`, `allowedOrigins` = **nombre** d'origines). Le logger applique
en plus un masque sur `/password|secret|token|authorization|apikey|hmac/`
(`backend/src/services/logger.ts`).

## 5. CSRF (`js/missing-csrf-middleware`) — 1 alerte

Sink visé : `app.ts:63` (usage de `cookieParser`).

Le constat est exact — il n'y a pas de jeton anti-CSRF — et la conclusion
« inapplicable » ne suffit pas. Le dispositif réel est le suivant, et il est
maintenant écrit dans le code, pas seulement dans une revue :

| Élément | Rôle |
|---|---|
| JWT d'accès en `Authorization: Bearer` | jamais lu depuis un cookie : un site tiers ne peut pas le joindre |
| Cookie `refresh_token` | `httpOnly`, `SameSite=Strict`, `Path=/api/auth`, `secure` en production |
| `requireSameOrigin()` (`middleware/origin.ts`) | refus **403 `CSRF_ORIGIN`** de toute méthode mutante dont l'`Origin` est inconnu, y compris `Origin: null` |
| CORS | une origine inconnue n'obtient aucun en-tête CORS (elle renvoyait auparavant un 500 trompeur) |

La règle `js/missing-csrf-middleware` reste **exclue** dans
`infra/github/codeql/codeql-config.yml`, avec ce motif recopié sur place. Une
exclusion sans motif écrit est une alerte masquée ; ici le motif est versionné
et testé (`tests/unit/guards.test.ts`, `tests/integration/api.test.ts`).

## 6. Alertes Dependabot — 28 alertes

### 6.1 Paquets qui ne sont plus dans l'arbre

`launch-editor` (4 alertes), `@fastify/busboy` (1 alerte) : **absents des cinq
`package-lock.json`** (vérifié : `grep -c` = 0). Ils étaient tirés par
`wrangler@3` et `vite@5`. Les correctifs 2.0.1 et 2.0.2 (wrangler 4.177.0,
vite 6.4.6) les ont supprimés ; Dependabot fermera ces alertes au prochain
passage, sans intervention.

### 6.2 Versions installées face aux plages vulnérables citées

| Paquet | Installé | Plage vulnérable citée dans l'alerte | État |
|---|---|---|---|
| `vite` | 6.4.6 | `<= 6.4.5` | hors plage |
| `react-router` / `react-router-dom` | 7.18.8 | `>= 6.0.0, <= 7.18.2` | hors plage |
| `wrangler` | 4.177.0 | `<= 4.60.0` | hors plage |
| `undici` | 8.13.1 (3 workers) | `<= 6.29.0` | hors plage |
| `esbuild` | 0.25.12 (via vite) / 0.28.2 (via tsx) | `<= 0.24.2` | hors plage |
| `express` | 4.22.3 | `>= 4.0.0, < 4.21.0` | hors plage |
| `zod` | 4.6.7 | — | — |

Les quatre workers partagent le même `undici` 8.13.1, installé comme dépendance
directe : il n'y a pas de copie transitive divergente à aligner.

### 6.3 Ce que « zéro alerte » ne signifie pas

`npm audit` renvoie 0 dans les cinq arbres, et les versions ci-dessus sortent de
toutes les plages citées. Cela ne veut pas dire « sans vulnérabilité » : cela
veut dire « aucune vulnérabilité **connue et publiée** dans la base consultée au
2026-12-25 ». Une dépendance hors plage peut rester vulnérable sans avis publié,
et une alerte Dependabot fermée ne vaut pas test d'intrusion.

## 7. Rejouer l'analyse

```bash
# dépendances (5 arbres)
(cd backend && npm audit --audit-level=low)
(cd frontend && npm audit --audit-level=low)
for w in ai-gateway wazuh-proxy ota-distributor; do (cd cloudflare/workers/$w && npm audit --audit-level=low); done

# règles CodeQL : voir infra/github/workflows/codeql.yml (à copier vers .github/workflows)
# garde-fous concernés, en local
(cd backend && npm test)                 # 40 tests unitaires
(cd backend && npm run test:integration) # 11 tests d'intégration
```

## Voir aussi

- `docs/SECURITE-DEPENDANCES.md` — historique des versions et Annexe A (revue du patch « 3 phases »)
- `SECURITY.md` — politique de signalement et tableau de couverture
- `infra/github/codeql/codeql-config.yml` — exclusion motivée de la règle CSRF
