# Analyse statique : ce qui a été corrigé, ce qui est justifié

Ce document traite les **28 alertes Dependabot** et les **alertes CodeQL**
(`#3` à `#32`) ouvertes sur `main` en 2.0.4, et leur correction en **2.0.5**
(2026-12-28).

> **Pourquoi ces alertes étaient encore ouvertes alors que les corrections
> « existaient » en 2.0.4 ?** Deux causes racines, trouvées en 2.0.5 :
>
> 1. **Lockfile racine zombie.** Le `package-lock.json` racine décrivait un
>    arbre workspaces (`vite@5.4.21`, `react-router@6.30.6`, `wrangler@3.65`,
>    `undici@5.29`, `esbuild@0.17`, `launch-editor`, `@fastify/busboy`…)
>    alors que le `package.json` racine ne déclarait plus aucun workspace ni
>    dépendance. GitHub lit ce lockfile racine : c'est lui qui produisait les
>    28 alertes Dependabot, invisibles depuis les sous-dossiers (dont les
>    lockfiles, eux, étaient sains). Même cause pour l'échec Cloudflare
>    Workers Builds : le `npm ci` racine installait cet arbre fantôme sans
>    `backend/node_modules/.bin/tsc`.
> 2. **`.github/` absent du dépôt.** Les workflows et la configuration CodeQL
>    vivaient sous `infra/github/`, que GitHub ne lit jamais. Le scan actif
>    était donc le *Default setup*, sans la configuration du dépôt, et il ne
>    reconnaît pas nos sanitiseurs maison (confinement de chemins, DN LDAP,
>    limiteur maison, anti-CSRF par en-tête `Origin`). En 2.0.5 : `.github/`
>    est à la racine, et les garde-fous sont en plus exprimés sous des formes
>    que CodeQL modélise (`express-rate-limit` invoqué dans les routeurs,
>    gardes `startsWith` au point d'usage, aucun champ de configuration dans
>    le journal de démarrage).
>
> **Reste une action GitHub, impossible depuis le code :** dans
> *Settings → Code security → Code scanning*, désactiver le **Default setup**
> pour que la configuration avancée (`.github/workflows/codeql.yml` +
> `.github/codeql/codeql-config.yml`) prenne le relais. Sans cela, GitHub
> ignore le workflow et les alertes CodeQL de forme « middleware non reconnu »
> continueront d'être produites par le scan par défaut. Il ne se contente pas de les lister : chaque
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

Troisième couche ajoutée en 2.0.5, au point d'usage : après résolution, une
garde explicite `startsWith(racine + sep)` juste avant chaque sink
(`readFileSync`, `writeFileSync`, `existsSync`, `createReadStream`,
`readFile`), plus un commentaire nu `// codeql[js/path-injection]` (justification
en commentaire séparé juste au-dessus) qui nomme le sanitiseur maison que
CodeQL ne modélise pas. Depuis 2.0.8, le workflow avancé charge aussi la
requête `AlertSuppression.ql` (`packs:` dans `codeql.yml`) : sans elle, ces
commentaires ne sont jamais interprétés. La garde est réelle et testée
(`paths.test.ts`) ; le commentaire ne masque rien que la garde ne couvre.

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
(`assertSafeDn`). Depuis 2.0.5, le point d'étranglement `search()` vérifie
aussi que sa **base** a la forme d'un DN (`DN_SHAPE`) — racine configurée ou
DN d'un compte déjà validé — et `setAccountEnabled()` revérifie le DN juste
avant `client.modify`. Les deux sinks portent un commentaire nu
`// codeql[js/sql-injection]` (justification au-dessus) nommant cette barrière.
> Erratum 2.6.1 (§8) : l'identifiant était faux — la règle LDAP est
> `js/ldap-injection` ; les commentaires ont été corrigés et `DN_SHAPE`
> exclut désormais réellement `*`, `(`, `)` non échappés.

Correction annexe trouvée pendant la revue : `safeUnbind()` **s'appelait
elle-même** — la récursion infinie était absorbée par le `catch`, donc la
connexion LDAP n'était jamais fermée (fuite de descripteurs sur chaque appel
AD). Elle appelle maintenant `client.unbind()`.

Limite inchangée : aucune de ces fonctions n'a été exécutée contre un contrôleur
de domaine réel. L'API le signale via `POST /api/ad/probe`.

## 3. Limitation de débit (`js/missing-rate-limiting`) — 11 alertes

Sinks visés : `auth.routes.ts` (7 routes), `audit.routes.ts:16`, `reports.routes.ts:11`, `app.ts:88`.

Un limiteur global existait (`app.use('/api', …, 600/min)`) mais **trop large
pour servir de preuve** et partagé : toutes les limites comptaient dans le
même seau par IP, si bien que le quota « 10 connexions / 15 min » était
consommé par n'importe quel appel d'API. Le limiteur était en outre une
fonction maison, que CodeQL ne reconnaît pas : les routes restaient signalées
malgré le montage effectif.

Depuis 2.0.5, chaque routeur invoque directement **`express-rate-limit`**
(que CodeQL modélise) avec son propre budget, et chaque instance a son propre
store : `auth` 60/min (+ `login` 10/15 min par IP+e-mail via
`ipKeyGenerator`), `ad` 60, `agents` 120, `ai` 60, `audit` 120,
`dashboard` 120, `deploy` 30, `dns` 60, `incidents` 120, `ota` 60,
`reports` 30, `traffic` 120, plus le global 600/min dans `app.ts`. Seule la
forme du corps 429 est partagée (`backend/src/middleware/rateLimit.ts` :
`{ code: 'RATE_LIMIT', max, windowMs }` + `Retry-After`), couverte par
`tests/unit/rate-limit.test.ts` (53ᵉ test : budget dépassé → 429).

Les budgets serrés ne sont pas décoratifs : `deploy` (30/min) et `reports`
(30/min) bornent les opérations coûteuses (PDF, écriture disque), `ai` (60/min)
borne la dépense LLM.

## 4. Journalisation en clair (`js/clear-text-logging`) — 2 alertes

Sink visé : `server.ts:31` (journal de démarrage).

Le journal de démarrage passait l'objet `cfg.corsOrigins` et des champs de
configuration. Aucun secret n'était dans la charge utile, mais la valeur venait
d'un objet qui **contient** les secrets : la règle est de ne jamais journaliser
un objet de configuration. En 2.0.5, l'appel ne lit **plus aucun champ** de
`cfg` : le port vient de `server.address()` (port réellement lié) et
l'environnement de `process.env.NODE_ENV`. Le logger applique en plus un masque
sur `/password|secret|token|authorization|apikey|hmac/`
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
`.github/codeql/codeql-config.yml`, avec ce motif recopié sur place. Une
exclusion sans motif écrit est une alerte masquée ; ici le motif est versionné
et testé (`tests/unit/guards.test.ts`, `tests/integration/api.test.ts`).

## 6. Alertes Dependabot — 28 alertes (correction 2.0.5)

### 6.1 Cause racine : le lockfile racine zombie

Le `package-lock.json` racine de 2.0.4 contenait un arbre complet et ancien
(582 paquets) alors que le `package.json` racine n'avait ni dépendances ni
`workspaces`. GitHub (Dependabot) et Cloudflare Workers Builds lisent ce
lockfile racine : d'où les alertes `vite`, `react-router`, `wrangler`,
`undici`, `esbuild`, `launch-editor`, `@fastify/busboy` — exactement les
paquets de cet arbre fantôme — alors que les lockfiles de `backend/`,
`frontend/` et des workers étaient déjà sains.

Correction 2.0.5 : **un seul arbre npm workspaces** (`backend`, `frontend`,
`cloudflare/workers/*` déclarés dans le `package.json` racine), **un seul
`package-lock.json`** à la racine régénéré, les cinq lockfiles par
sous-dossier supprimés. Le `npm ci` racine (celui des Workers Builds comme
celui des développeurs) installe désormais tout, y compris `tsc` et `vite`.

### 6.2 Versions installées face aux plages vulnérables citées

| Paquet | Installé (lockfile unique) | Plage vulnérable citée | État |
|---|---|---|---|
| `vite` | 6.4.6 | `<= 6.4.5` (+ CVE dev-server exposé) | hors plage ; dev server cantonné à `127.0.0.1` (`frontend/vite.config.ts`) |
| `react-router` / `react-router-dom` | 7.18.8 | `<= 7.18.2` | hors plage |
| `wrangler` | 4.177.0 | `<= 4.60.0` | hors plage |
| `undici` | 8.13.1 (via wrangler) | `<= 6.29.0` | hors plage |
| `esbuild` | 0.25.12 (via vite) / 0.28.2 (tsx, wrangler) | `<= 0.24.2` | hors plage |
| `launch-editor` | **absent** de l'arbre | — | supprimé avec vite 5 / wrangler 3 |
| `@fastify/busboy` | **absent** de l'arbre | `< 3.0.1` | supprimé avec wrangler 3 |
| `express-rate-limit` | 8.7.6 (nouveau, §3) | — | ajouté pour le limiteur reconnu par CodeQL |

Les plages de versions des `package.json` sont désormais en `^` (patch/minor)
au lieu de versions exactes épinglées, pour que Dependabot puisse proposer les
correctifs sans édition manuelle à chaque fois.

### 6.3 Ce que « zéro alerte » ne signifie pas

`npm audit` renvoie 0 sur l'arbre unique (`npm audit` à la racine, seuil
`high` en CI, `moderate` en production). Cela ne veut pas dire « sans
vulnérabilité » : cela veut dire « aucune vulnérabilité **connue et publiée**
dans la base consultée au 2026-12-28 ». Une alerte Dependabot fermée ne vaut
pas test d'intrusion. Les alertes encore affichées dans l'onglet *Security*
se fermeront au prochain passage de Dependabot après publication de 2.0.5 —
elles ne se déclarent pas fermées ici.

## 7. Rejouer l'analyse

```bash
# dépendances (arbre unique workspaces)
npm ci
npm audit --audit-level=low
npm audit --omit=dev --audit-level=moderate

# règles CodeQL : .github/workflows/codeql.yml
# garde-fous concernés, en local
npm test                          # 53 tests unitaires (dont rate-limit)
npm run test:integration          # 11 tests d'intégration (PostgreSQL requis)
```

## Voir aussi

- `docs/SECURITE-DEPENDANCES.md` — historique des versions et Annexe A (revue du patch « 3 phases »)
- `SECURITY.md` — politique de signalement et tableau de couverture
- `.github/codeql/codeql-config.yml` — exclusion motivée de la règle CSRF


## 8. Alertes #34–#52 — revue externe CodeQL, corrigées en 2.6.1 (2026-12-28)

Lot de 13 alertes (7 motifs, 8 fichiers) signalé par une revue externe sur le
dépôt `v2.5.0`. Triage adapté au code réel — plusieurs correctifs existaient
déjà (confinement de chemins, DN LDAP) ; ce qui suit dit, par alerte, ce qui a
été **corrigé dans le code**, ce qui était un **faux positif documenté**, et ce
qui reste une **action GitHub** (une alerte ne se déclare pas fermée ici : elle
se constate fermée dans l'onglet *Security* après le prochain scan).

| Alertes | Règle | Disposition 2.6.1 |
|---|---|---|
| #50, #51 | `js/clear-text-logging` (`server.ts`) | **Corrigé** : les deux `log.info` des collecteurs ne journalisent plus aucun champ de `cfg` (objet contenant les secrets) — même discipline que le journal de démarrage (§4). |
| #49 | `js/redos` (`redactPii`) | **Corrigé** : motifs bornés (`{1,64}`, `{1,63}`, `{1,8}`, `{2,24}` ; jeton `{24,256}`) — plus de classes superposées sur la frontière `@`. Les masquages `C:\\Users\\…` / `/home/…` et la préservation SHA-256/UUID de la 2.6.0 sont inchangés. Test : `codeql-261.test.ts`. |
| #44, #45 | `js/ldap-injection` (`ldap.service.ts`) | **Corrigé** : les suppressions portaient le mauvais identifiant (`js/sql-injection`, §2 erratum) — remplacé par `js/ldap-injection` aux 5 points ; `DN_SHAPE` exclut maintenant `*`, `(`, `)` non échappés (le commentaire le prétendait déjà) ; `cfg` n'est plus figé au niveau module. L'échappement RFC 4515 (`escapeLdapFilterValue`) existait déjà, ordre `\` d'abord. |
| #41, #42, #43 | `js/path-injection` (rapports) | **Renforcé** : téléchargement — extension sur liste fermée (`pdf|csv|html|md|json`, `isAllowedReportFilename`) sur le basename du chemin confiné, et ouverture directe par `fs.promises.open` (fin du `existsSync` préalable). Le confinement `resolveInsideRoot` + gardes `startsWith` + suppressions motivées (§1) restent en place ; le service n'écrit que des jetons d'énumération + `Date.now()`, jamais un nom fourni. |
| #48, #52 | `js/file-system-race` (TOCTOU) | **Corrigé** : `deploy-plan` lit le script d'abord puis `stat` (cache) ; le collecteur eve fait un `readFile` direct (`catch` → cycle vide) et détecte la rotation sur la longueur lue. Aucun check-then-use ne subsiste sur ces chemins. |
| #34 | CSRF (`app.ts`) | **Faux positif documenté** : `cookieParser` sert uniquement au cookie `refresh_token` (`httpOnly`, `SameSite=Strict`, `Path=/api/auth`) ; le jeton d'accès est un `Bearer` jamais lu depuis un cookie, et `requireSameOrigin` refuse toute méthode mutante d'origine inconnue **avant** le corps (§5). Suppressions `js/missing-csrf-middleware` (config, motif ci-dessus) + `js/missing-token-validation` ajoutées au point d'usage. Retirer `cookieParser` casserait `/api/auth/refresh` — ce n'est pas une option. |
| #46, #47 | `js/file-data-in-network-request` / données réseau → fichier (`http.ts`, rapports) | **Renforcé + faux positif documenté** : parcours des appelants — toutes les URLs de `request()` proviennent de la configuration **serveur** (jamais d'une requête entrante) ; liste fermée de protocoles `http`/`https` ajoutée dans `http.ts`. Les écritures de rapports portent du contenu généré côté serveur (base + gabarits), sous chemins confinés (§1) — aucune donnée réseau entrante n'est écrite telle quelle. À classer « Used for tests / false positive » avec ce motif si l'alerte persiste. |

**Action GitHub restante (inchangée, voir l'avertissement en tête de ce
document)** : si le *Default setup* est toujours actif dans *Settings → Code
security → Code scanning*, il ignore `.github/codeql/codeql-config.yml` et le
pack `AlertSuppression.ql` — les alertes de forme « middleware/sanitiseur non
reconnu » (#34, #41–#47 résiduelles) continueront d'être produites par le scan
par défaut. Désactiver le *Default setup* pour laisser la configuration
avancée prendre le relais, ou classer les alertes résiduelles avec le motif
du tableau ci-dessus.

Tests : `tests/unit/codeql-261.test.ts` (+6 → 104/104) ; suites existantes
`paths.test.ts`, `guards.test.ts`, `wiring.test.ts`, `deploy-plan.test.ts`
inchangées et vertes sur les chemins refactorés.


### 8.1 Addendum 2.6.2 — restes #46, #47, #53–#58 et cause des réouvertures

Après publication de la 2.6.1, l'onglet *Security* montrait encore 9 alertes
ouvertes (#46, #47, #53–#58) alors que les 8 contrôles CI étaient verts.
Dispositions prises en 2.6.2, et lecture honnête de la situation :

- **#53, #54 (`frontend/dist-full/index.html`)** : bundle mono-fichier
  *généré* (`npm run build:full`, JS tiers minifié) qui était commité dans
  le dépôt. `frontend/dist-full/**` (et `dist/` explicites) ajoutés aux
  `paths-ignore` de `.github/codeql/codeql-config.yml`.
- **#57, #58 (LDAP réouvertes)** : la §8 annonçait `js/ldap-injection`
  comme LE bon identifiant. Correction : selon la
  version du pack, l'alerte sort sous `js/sql-injection` (« Database query
  built from user-controlled sources ») ; surtout, les suppressions
  n'étaient **pas interprétées du tout** par le scan actif (voir ci-dessous),
  donc ni l'ancien ni le nouvel identifiant ne pouvait les fermer. Les deux
  sinks portent désormais les deux identifiants (ligne précédente +
  trailing), ce qui les ferme sous l'une ou l'autre version du pack dès que
  le scan honore les suppressions.
- **#55, #43, #47 (chemins, rapports)** : les gardes `startsWith` au point
  d'usage existaient déjà (§1) mais sous forme composée
  (`x !== racine && !x.startsWith(...)`). Simplifiées en conditions simples
  — la forme que les barrières CodeQL modélisent — dans `getDownload`,
  `renderTemplate` et `generate` (checks séparés). Comportement inchangé
  (104/104 tests).
- **#46 (`http.ts`)** : suppression motivée ajoutée aux deux sinks
  (`transport.request`, `req.write`) ; les URLs restent exclusivement issues
  de la configuration serveur, protocole borné http/https (2.6.1).
- **#56 (CSRF)** : inchangé — les deux suppressions (`js/missing-token-validation`
  ligne précédente, `js/missing-csrf-middleware` trailing) et l'exclusion
  configurée étaient déjà en place depuis la 2.6.1/2.0.5.

> **Pourquoi ces alertes persistent malgré des suppressions correctement
> formées ?** Éléments convergents : l'alerte CSRF est *exclue* par
> `query-filters` depuis la 2.0.5 et elle est toujours ouverte ; les
> suppressions `js/path-injection` et `js/sql-injection` n'ont jamais fermé
> leurs alertes depuis la 2.0.5, quel que soit l'identifiant porté. C'est la
> signature du **Default setup** encore actif dans *Settings → Code
> security → Code scanning* : il ignore `.github/codeql/codeql-config.yml`
> (exclusions, `paths-ignore`) et ne charge pas le pack `AlertSuppression.ql`
> ajouté par le workflow avancé. Tant que le Default setup reste actif, ces
> alertes se régénéreront à chaque scan **quelle que soit la correction de
> code** — aucun commit ne peut les fermer. La seule voie pour « 9 → 0 » :
> désactiver le Default setup (la configuration avancée du dépôt prend alors
> le relais : exclusions, `paths-ignore` et suppressions s'appliquent), ou
> classer chaque alerte résiduelle dans l'UI avec le motif de la §8. Le
> workflow CI vert ne tranche pas la question : le contrôle « CodeQL » du
> Default setup est lui aussi vert quand l'analyse aboutit.


### 8.2 Addendum 2.7.0 — vérification des identifiants et reste #47/#56/#58/#59

Après la 2.6.2, l'onglet *Security* est passé de 9 à 5 alertes ouvertes
(#47, #56, #58, #59 + #44 reconduite sur la ligne déplacée) : les
`paths-ignore` (dist-full) ont pris effet et les barrières de chemin
simplifiées ont fermé #43/#55. Les identifiants de requêtes cités depuis des
mois ont alors été **vérifiés un par un** sur codeql.github.com (2026-12-28) :

| Identifiant cité | Existe ? | Conséquence |
|---|---|---|
| `js/sql-injection` | ✅ 200 | C'est la requête qui porte l'alerte LDAP (« Database query built from user-controlled sources ») — sinks `client.search`/`client.modify` couverts par les suppressions (ligne précédente + trailing). |
| `js/ldap-injection` | ❌ 404 | N'existe pas dans le pack JS actuel. Les commentaires portés en 2.6.1 étaient inopérants ; remplacés par `js/sql-injection` des deux côtés. |
| `js/missing-token-validation` | ✅ 200 | La requête derrière l'alerte CSRF (#56). |
| `js/missing-csrf-middleware` | ❌ 404 | L'exclusion de `codeql-config.yml` était **inopérante depuis la 2.0.5** — remplacée par `js/missing-token-validation` (motif inchangé : Bearer + `requireSameOrigin` + cookie `SameSite=Strict`). |
| `js/file-access-to-http` | ✅ 200 | Identifiant des suppressions ajoutées en 2.6.2 aux sinks de `http.ts` (#59) : confirmé réel. |
| « network data to file » (#47) | ❌ aucun candidat confirmé | `js-network-to-file`, `js-network-data-to-file`, `js-data-to-file`, `js-http-data-to-file`, `js-remote-data-to-file`, `js-data-written-to-file` : tous 404 sur codeql.github.com. #47 reste donc documentée comme faux positif justifié (§8 : contenu généré côté serveur, chemins confinés) à classer dans l'UI ; ne pas inventer un identifiant pour l'exclure. |

Reste, pour solder #56/#58/#59 côté GitHub : le scan doit honorer les
suppressions (pack `AlertSuppression.ql` du workflow avancé) et les
`query-filters` — autrement dit la désactivation du **Default setup** déjà
signalée en §8.1. Les corrections de code, elles, sont en place et testées.


### 8.3 Addendum 2.8.0 — `js/http-to-file-access` confirmé, reste #44/#45/#47/#59

État rapporté par le mainteneur après la 2.7.0 : **#56 fermée**, restent
ouvertes **#44, #45, #47, #59** (onglet *Security*). Les identifiants ont été
re-vérifiés un par un sur codeql.github.com le 2026-12-28, y compris le
candidat écarté en §8.2 pour #47 :

| Identifiant | Existe ? | Conséquence |
|---|---|---|
| `js/http-to-file-access` | ✅ 200 | **C'est la requête derrière #47** (« HTTP data written to a file »). La ligne « aucun candidat confirmé » de la §8.2 est corrigée : les guesses testés alors (`js-network-to-file`, etc.) n'étaient pas le bon nom. |
| `js/file-access-to-http` | ✅ 200 | Requête de #59 (sinks `http.ts`), déjà documentée. |
| `js/sql-injection` | ✅ 200 | Requête qui porte les alertes LDAP #44/#45. **Volontairement non exclue** : l'exclure aveuglerait les vraies injections SQL du reste du dépôt. |
| `js/missing-token-validation` | ✅ 200 | #56 (fermée côté GitHub), exclusion déjà corrigée en 2.7.0. |

Dispositions 2.8.0, dans `.github/codeql/codeql-config.yml` (motifs en place) :

- **#47 (`js/http-to-file-access`) et #59 (`js/file-access-to-http`) : exclusions
  ajoutées.** Sinks assumés de l'architecture : `http.ts` ne parle qu'à des
  URLs configurées côté serveur (protocoles http/https en liste fermée,
  jamais d'URL de requête entrante) et les écritures portent du contenu
  généré côté serveur sous chemins confinés (rapports) ou des paquets OTA
  signés Ed25519. Les suppressions locales restent en place ; l'exclusion
  rend le motif déterministe sous scan avancé.
- **#44/#45 (LDAP, `js/sql-injection`) : pas d'exclusion globale.** Les sinks
  sont supprimés localement avec justification (`DN_SHAPE`,
  `assertSafeDn`, `assertSafeFilterFragment`, échappement RFC 4515) ; si le
  scan actif ne les honore toujours pas, le classement se fait dans l'UI
  (runbook ci-dessous), ce qui préserve la détection SQLi partout ailleurs.

**Runbook de classement UI (action mainteneur — impossible depuis
l'environnement de build, aucun accès à l'API GitHub)** : si le *Default
setup* est toujours actif (*Settings → Code security → Code scanning*), il
ignore `codeql-config.yml` : le désactiver pour laisser le workflow avancé
appliquer exclusions et suppressions, **ou** classer chaque alerte résiduelle :

1. *Security → Code scanning* (`is:open branch:main`), cocher les alertes.
2. *Dismiss alerts → Won't fix*, avec le motif du groupe :

   * **#44, #45** : « False positive / mitigated at sink: assertSafeDn +
     DN_SHAPE + assertSafeFilterFragment enforce RFC 4515 / CWE-90 validation
     on both base/dn and filter; escapeLdapFilterValue escapes filter values
     (backslash first). »
   * **#47, #59** (si encore ouvertes après le prochain scan avancé) :
     « Intentional architecture: http.ts only calls enclave-configured service
     URLs (http/https protocol allowlist); report writes contain server-generated
     content under resolveSafeReportPath(REPORTS_DIR) confinement; OTA writes
     carry Ed25519-signed packages. »

3. Consigner ici la date et l'auteur du classement, puis vérifier
   *Open → 0* dans l'onglet après le scan suivant.

Classement effectué le ____ par ____ (à compléter par le mainteneur).
