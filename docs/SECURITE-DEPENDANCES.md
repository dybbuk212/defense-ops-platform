# Sécurité des dépendances et revue d'un patch externe

Ce document consigne trois choses distinctes, volontairement séparées :

1. l'**état réel** des vulnérabilités du dépôt, mesuré avec `npm audit` ;
2. la **revue** d'un ensemble de correctifs proposés de l'extérieur (dont une
   partie était inventée, et dont le code contenait des défauts exploitables) ;
3. les **correctifs effectivement appliqués** ici, avec leurs tests.

---

## 1. État réel avant intervention

`npm audit` exécuté le 2026-12-25 sur les quatre arbres de dépendances :

| Arbre | low | moderate | high | critical | total |
|---|---|---|---|---|---|
| `backend/` | 4 | 3 | 4 | 0 | **11** |
| `frontend/` | 0 | 1 | 4 | **1** | **6** |
| `cloudflare/workers/*` (×3) | 0 | 1 | 5 | 0 | **6 chacun** |

Avis notables réellement présents :

| Paquet | Version alors installée | Avis |
|---|---|---|
| `express` | 4.19.2 | XSS via `response.redirect()`, plus `body-parser`, `cookie`, `path-to-regexp`, `qs`, `send`, `serve-static` |
| `body-parser` | 1.20.2 | DoS sur `urlencoded`, limite silencieusement ignorée, octets de fin après corps compressé |
| `path-to-regexp` | 0.1.7 | ReDoS par retour arrière, ReDoS multi-paramètres |
| `cookie` | 0.4.1 | caractères hors bornes acceptés dans nom/domaine |
| `zod` | 3.23.8 | épuisement mémoire sur collections contraintes surdimensionnées |
| `vite` | 5.3.5 | **critique** : multiples contournements de `server.fs.deny`, exécution de code via serveur de développement exposé |
| `postcss` | 8.4.40 | lecture arbitraire de fichiers via `sourceMappingURL` |
| `react-router` / `react-router-dom` | 6.25.1 | redirections ouvertes (dont bypass par barre oblique inverse et tabulation) |
| `wrangler` / `undici` | 3.65.1 / 6.x | avis transitifs (miniflare, esbuild, busboy) |

Aucun de ces avis n'était connu au moment de la rédaction initiale du dépôt :
c'est le résultat d'une passe `npm audit` **exécutée**, pas d'une supposition.

---

## 2. Revue critique des correctifs proposés de l'extérieur

Le patch reçu affirmait s'appuyer sur « les rapports Dependabot et CodeQL du
référentiel », avec des alertes numérotées (#1 à #25). Constat :

| Affirmation reçue | Réalité vérifiable |
|---|---|
| « les rapports Dependabot de ton dépôt » | le dépôt n'a **jamais été publié** sur GitHub ; aucun SARIF, aucun historique d'alertes n'existe. Ces numéros ne peuvent provenir d'aucun rapport. |
| « CodeQL a détecté une injection LDAP » | aucun workflow CodeQL n'existait, et **aucune valeur utilisateur n'entre dans un filtre LDAP** dans ce code (filtres constants). |
| « il manque le rate limiting » | `backend/src/middleware/rateLimit.ts` existe et est monté : 600 req/min global, 10 tentatives de connexion / 15 min par IP+email. |
| « il manque l'intégration Wazuh » | `backend/src/services/wazuh.client.ts` existe (agents, manager, indexer) — et n'utilise pas l'endpoint inexistant proposé plus bas. |
| « backend 100 % prêt pour la production » | le code fourni contient un endpoint de confinement qui renvoie un succès sans rien faire, et un service de déploiement qui fabrique ses étapes. |

### 2.1 Les versions proposées n'auraient pas corrigé les avis

| Paquet | Version proposée | Encore vulnérable ? |
|---|---|---|
| `express` | `^4.21.2` | **oui** — l'avis couvre `<= 4.22.2` ; il faut 4.22.3 |
| `vite` | `^6.0.7` | **oui** — l'avis couvre `<= 6.4.5` ; il faut ≥ 6.4.6 |
| `postcss` | `^8.4.49` | **oui** — l'avis couvre `<= 8.5.22` ; il faut ≥ 8.5.23 |
| `react-router` / `react-router-dom` | `^7.1.1` | **oui** — l'avis couvre `6.0.0 – 7.18.2` |
| `path-to-regexp` | `^8.2.0` en dépendance **directe** | inopérant : Express 4 embarque sa propre 0.1.x ; la dépendance directe ne remplace rien |
| `undici` | `^6.21.0` | **oui** — l'avis couvre `<= 6.29.0` |
| `axios` | ajouté en dépendance | inutile : ce dépôt utilise `fetch` via `services/http.ts` ; une dépendance en plus, c'est une surface d'attaque en plus |
| `@types/express@^5` avec `express@4` | — | casse la compilation en mode strict (signatures de handlers) |

### 2.2 Défauts dans le code proposé

**a) `secure-path.ts` — le garde-fou de traversée ne protège pas.**

```ts
const resolvedPath = path.resolve(baseDir, normalizedInput);
if (!resolvedPath.startsWith(path.resolve(baseDir))) throw ...
```

`"/var/reports-evil/x"` commence par `"/var/reports"` : la comparaison par
préfixe de chaîne laisse donc sortir de la racine. De plus la regex de
« nettoyage » est inutile (`path.resolve` normalise déjà) et l'erreur levée est
générique, donc renvoyée en **500** par le gestionnaire d'erreurs.

**b) `escapeLDAP()` — la barre oblique inverse n'est pas échappée.**

```ts
str.replace(/[\(\)\*\x00]/g, '\\$&')
```

En RFC 4515, `\` doit être échappé **en premier**. Sans cela, une valeur
contenant `\2a` est interprétée comme un `*` littéral : injection de joker,
`(sAMAccountName=\2a)` correspondant à n'importe quel compte. Les caractères de
contrôle autres que NUL ne sont pas traités non plus.

**c) `wazuh.service.ts` — appels à des endpoints qui n'existent pas.**

* `GET /alerts` n'existe pas sur l'API du manager Wazuh v4 : les alertes sont
  dans l'indexer (`wazuh-alerts-*`). L'appel échoue systématiquement.
* `POST /active-response` avec `agent_id` est faux : l'API attend
  `PUT /active-response` avec `agents_list` (tableau) et des privilèges nommés
  par commande.

**d) `audit.service.ts` — la chaîne d'audit ne peut pas être vérifiée.**

* À l'insertion : `payload` contient `Date.now()`. À la vérification :
  `new Date(row.createdAt).getTime()`. Les deux valeurs ne coïncident pas →
  `verifyIntegrity()` déclare une altération dès la deuxième entrée.
* La requête renvoie la colonne `hash_chain` mais le code lit `row.hashChain`
  (`undefined`) : la comparaison échoue encore.
* Aucun verrou : deux écritures concurrentes lisent le même « dernier hash » et
  **fourchent** la chaîne.
* SHA-256 non clé : quiconque peut écrire en base peut recalculer une chaîne
  cohérente — aucune valeur de preuve.

**e) `incident.controller.ts` — faux succès sur une action de confinement.**

```ts
const incident = (await incidentService.getIncidents())[0]; // Simplified
res.json({ success: true, message: 'Host isolation triggered' });
```

Aucune isolation n'est demandée, la réponse affirme le contraire. C'est
exactement le comportement que ce dépôt interdit : une action destructive doit
être réelle, bornée, réversible et tracée — ou refusée explicitement.

**f) `deploy.service.ts` — déploiement fabriqué.**

Les cinq étapes sont des littéraux `{ status: 'ok' }` ; aucun appel WinRM. Le
service journalise ensuite `deployment_completed` dans la chaîne d'audit, ce qui
**pollue la preuve** avec un événement qui n'a pas eu lieu.

**g) Frontend — le code ne compile pas.**

`</div3>` dans `IncidentList.tsx` (balise invalide), imports de
`@/components/ui/*` (shadcn non installé dans ce dépôt), `Checkbox` explicitement
« supposé disponible ». Et les écrans affichent des valeurs codées en dur
(87 %, 62 endpoints, 3 alertes) présentées comme l'interface de production, en
contradiction avec la règle « aucune donnée inventée ».

**h) Workflow `security.yml` — invalide pour CodeQL.**

* `languages: javascript, typescript` : une seule langue par analyse, la valeur
  correcte est `javascript-typescript`.
* `category: "/language:javascript,typescript"` : même problème.
* `autobuild` après des `npm ci` manuels : sur un projet TS transpilé, la
  combinaison est fragile.
* Aucun bloc `permissions: security-events: write` : l'envoi des résultats
  échoue.
* `npm audit` sans `package-lock.json` versionné : audit non reproductible.

---

## 3. Correctifs appliqués ici

### 3.1 Dépendances

| Arbre | Avant | Après | `npm audit` |
|---|---|---|---|
| `backend/` | 11 avis (4 high) | express 4.22.3 · body-parser 1.20.9 · path-to-regexp 0.1.13 · cookie 0.7.2 · qs 6.16.3 · send 0.19.2 · serve-static 1.16.3 · zod 4.6.7 · tsx 4.23.16 | **0** |
| `frontend/` | 6 avis (1 critical) | vite 6.4.6 · postcss 8.5.35 · react-router-dom 7.18.8 · @vitejs/plugin-react 4.7.0 | **0** |
| `cloudflare/workers/*` | 6 avis chacun | wrangler 4.177.0 · undici 8.13.1 · miniflare 5.x · @cloudflare/workers-types 4.20260702.1 | **0** |

Deux montées de version majeure ont été menées jusqu'au bout des tests :
`zod 3 → 4` (0 erreur de compilation, 28 tests unitaires verts) et
`react-router-dom 6 → 7` (0 erreur, build de production vert).

`path-to-regexp` n'est **pas** ajouté en dépendance directe : la version sûre
arrive transitivement avec `express@4.22.3`. Ajouter une dépendance directe
inutilisée aurait été du bruit, pas une correction.

### 3.2 Vulnérabilités réelles trouvées dans **notre** code

| # | Fichier | Défaut | Correction | Test |
|---|---|---|---|---|
| 1 | `modules/reports/reports.controller.ts` | `getDownload` acceptait tout chemin existant : `?path=/etc/passwd` renvoyait le fichier (lecture arbitraire) | confinement via `resolveInsideRoot(cfg.REPORTS_DIR, …)` | `tests/unit/paths.test.ts` (7 cas) + intégration (6 chemins) |
| 2 | `modules/audit/audit.service.ts` | `importDerived(dir)` lisait `${dir}/controls.json` avec `dir` fourni par la requête | racine d'import unique `AUDIT_IMPORT_ROOT`, chemin résolu et confiné | intégration (`/etc`, `../../etc`, `/root` refusés) |
| 3 | `services/ldap.service.ts` | aucun échappement de valeur disponible, filtre interpolé tel quel | `escapeLdapFilterValue()` (RFC 4515, `\` d'abord) + `assertSafeFilterFragment()` | `tests/unit/paths.test.ts` |

Le garde-fou 1 mérite d'être souligné : l'ancien test `!path.includes('..')`
semble prudent et ne l'est pas — un chemin **absolu** ne contient pas `..`.

### 3.3 Ce qui n'a **pas** été changé, et pourquoi

| Élément | Décision | Raison |
|---|---|---|
| `ldapjs@2.3.3` | conservé | aucun avis npm, mais plus maintenu en amont ; le remplacer est un chantier à part (voir `SECURITY.md`) |
| `bcryptjs` | conservé | pas de binaire natif à compiler ; `bcrypt` natif imposerait une chaîne de build dans les images |
| rate limit en mémoire | conservé | suffisant pour une instance ; Redis nécessaire en multi-instances, documenté |
| `helmet@7` | conservé | l'avis proposé `^8.0.0` n'apporte rien ici (pas d'avis npm sur notre version) |

---

## 4. Reproductibilité

```bash
cd backend   && npm ci && npm audit --audit-level=high && npm test
cd frontend  && npm ci && npm audit --audit-level=high && npx vite build
for w in cloudflare/workers/*/; do (cd "$w" && npm ci && npm audit --audit-level=high); done
```

Résultats attendus au 2026-12-25 : **0 avis** sur les quatre arbres,
**28 tests unitaires** et **9 tests d'intégration** verts, build frontend vert.

## 5. Limites de ce document

* `npm audit` ne voit que les avis publiés : une vulnérabilité sans avis reste
  invisible (aucun test de pénétration n'a été réalisé).
* Les versions ont été installées et testées, mais **aucun déploiement réel**
  n'a eu lieu : Docker, Cloudflare et Terraform restent non exécutés.
* Les avis évoluent : relancer `npm audit` et la CI hebdomadaire
  (`security-scan.yml`) fait partie du dispositif, pas de l'optionnel.
