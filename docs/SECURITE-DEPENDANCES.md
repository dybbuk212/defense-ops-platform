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

---

# Annexe A — Revue du patch « 3 phases » (Vault / Cloudflare / CI/CD)

Deuxième lot reçu, toujours présenté comme « prêt pour la production ». Verdict :
**aucune de ses corrections n'est applicable telle quelle** ; trois de ses
affirmations sont réfutées par exécution, et deux composants proposés
introduisent des risques supérieurs à ceux qu'ils prétendent corriger.

## A.1 Versions proposées : encore vulnérables

| Paquet | Version proposée | Plage vulnérable | Verdict |
|---|---|---|---|
| `vite` | `^6.4.3` (et `overrides`) | `<= 6.4.5` | vulnérable |
| `react-router` / `-dom` | `^7.1.1` | `6.0.0 – 7.18.2` | vulnérable |
| `wrangler` | `^3.114.17` | `<= 4.60.0` | vulnérable |
| `undici` | `^6.21.0` | `<= 6.29.0` | vulnérable |
| `esbuild` | `^0.24.0` | `<= 0.24.2` | vulnérable |
| `@fastify/busboy` | `^3.0.0` | `<= 3.2.1` | vulnérable |

Le patch applique en plus `overrides` **et** `rm -rf node_modules package-lock.json` :

* `overrides` masque une dépendance transitive sans corriger l'appelant, et rend
  la résolution non reproductible entre environnements ;
* supprimer le lockfile casse `npm ci` — donc la CI, qui l'exige, et la
  reproductibilité de toute la chaîne de preuve logicielle.

Dans ce dépôt, les versions sûres ont été atteintes **sans** `overrides`
(express 4.22.3, vite 6.4.6, react-router-dom 7.18.8, wrangler 4.177.0), et le
lockfile est versionné.

## A.2 Le garde-fou de chemin proposé est celui qui a déjà été corrigé

Le patch réutilise `validatePath()` avec `resolvedPath.startsWith(baseDir)` —
la comparaison par préfixe de chaîne qui laisse passer `/var/reports-evil`.
Il cite aussi `req.query.file` dans un service qui n'a pas cette signature
(`reports.service.generate()` prend `type`, `format`, `actor`). Copier ce code
ne compile pas, et s'il compilait, il ne protégerait pas.

Ce dépôt utilise `resolveInsideRoot()` (`backend/src/services/paths.ts`) fondé
sur `path.relative`, avec 7 cas de test dont le répertoire frère et l'octet NUL.

## A.3 Trois affirmations réfutées par exécution

| Affirmation | Test exécuté | Résultat réel |
|---|---|---|
| « le SQL POA&M fonctionne » | `SELECT … FROM audit_records r JOIN deployments d ON …` sur la base migrée | `ERROR: relation "audit_records" does not exist` — et `deployments` n'a pas de colonne `org_id` (schéma réel : `assessment_results`, `controls`, `practices`, `poam_items`) |
| « `npm run ts-node scripts/generate-poam.ts` » | exécution dans `backend/` | `npm error Missing script: "ts-node"` — le dépôt utilise `tsx`, et `ts-node` n'est pas une dépendance |
| « le script écrit `reports/POAM-*.csv` » | `__dirname` dans un module `"type": "module"` | `undefined` → `ReferenceError` au premier `path.join(__dirname, …)` |

À quoi s'ajoutent deux incohérences d'API :

* `POST /api/incidents/simulate`, `POST /api/incidents/:id/contain`,
  `GET /api/incidents/:id/analysis`, `GET /api/audit/verify` **n'existent pas**.
  Les routes réelles sont `/api/incidents/:id/transition`, `/api/incidents/:id/playbook`,
  `/api/traffic/isolate`, `/api/audit/chain`.
* `POST /api/v1/active-response {command, agent_id}` n'est pas l'API Wazuh v4
  (`PUT /active-response` + `agents_list`), et `POST /api/v1/firewall/alias`
  n'est pas l'API pfSense v2 (`/api/v2`, et l'ajout d'adresse passe par l'objet
  alias complet).

## A.4 Deux composants qui introduisent un risque supérieur

**a) Isolation réseau sans rollback, avec une signature piégeuse.**

```ts
async isolateHost(ipAddress: string, durationSeconds: number = 3600, justification: string)
```

Un paramètre obligatoire après un paramètre à valeur par défaut ne déclenche pas
TS1016 (vérifié : la compilation passe), mais l'appel naturel
`isolateHost(ip, justification)` place la **justification dans la durée** :

```
{"ipAddress":"10.0.0.21","durationSeconds":"règle 92650 : accès LSASS suspect",
 "typeOfDuration":"string","rollbackMs":null}
```

Résultat : `Number(duration)` = `NaN`, donc aucune borne de rollback — le poste
reste bloqué indéfiniment. Le code le dit lui-même : le rollback est « simulado
vía cron… en producción usa BullMQ ». Une action destructive non réversible
programmée par défaut est exactement ce que ce dépôt interdit.

Dans ce dépôt : `POST /api/traffic/isolate` exige une justification ≥ 15
caractères, borne la durée à 60–3600 s, persiste un jeton de rollback, et le job
`traffic.expire-isolations` s'exécute toutes les 60 s (vérifié : dry-run puis
rollback réels dans le smoke test).

**b) Signature OTA : mauvais format de clé, mauvais champ, mauvais code HTTP.**

```ts
await verifySignature(scriptBody, script.httpMetadata.customMetadata.signature, env.PUBLIC_KEY_BASE64)
```

* `ssh-keygen -t ed25519` (utilisé par son script d'initialisation) produit une
  clé **OpenSSH**, que `crypto.subtle.importKey()` **n'accepte pas** : il faut du
  SPKI/PKCS#8 (`openssl genpkey -algorithm ED25519`).
* `httpMetadata` ne porte pas de `customMetadata` (c'est un champ de l'objet R2),
  et rien ne vérifie sa présence : `script.httpMetadata.customMetadata` lève une
  `TypeError` avant toute vérification.
* Une signature invalide renvoie **500** (erreur serveur) au lieu de **403** :
  l'appelant ne peut pas distinguer « paquet corrompu » de « serveur en panne ».
* `tweetnacl` est ajouté alors que le runtime Workers implémente Ed25519
  nativement (`crypto.subtle.verify('Ed25519', …)`) — une dépendance de plus pour
  une primitive déjà disponible.

Le worker `ota-distributor` de ce dépôt utilise WebCrypto, échoue en mode fermé
si l'import de clé échoue, et le backend signe au format PEM côté serveur
(`docs/SECRETS.md` §4).

**c) `wrangler deploy --env production` est un leurre dans ce dépôt.**

Exécuté réellement (`--dry-run`, aucun compte requis) :

```
▲ [WARNING] Processing wrangler.toml configuration:
    - No environment found in configuration with name "production".
      Before using `--env=production` there should be an equivalent
      environment section in the configuration.
```

wrangler 4 traite cela comme un **avertissement** et déploie la configuration de
haut niveau : la commande « production » déploie en réalité l'environnement par
défaut. Soit on ajoute un bloc `[env.production]`, soit on retire `--env`. Le
dépôt ne prétend pas déployer en production : les workers ne sont **pas**
déployés.

## A.5 CI/CD proposée : plusieurs défauts structurels

| Défaut | Conséquence |
|---|---|
| `needs: [dependabot-audit, codeql-analysis]` dans un **autre** fichier de workflow | `needs` ne référence que des jobs du même workflow → workflow invalide, jamais exécuté |
| `matrix.language: ['javascript', 'typescript']` | CodeQL n'accepte pas `typescript` ; la valeur est `javascript-typescript` |
| `EXPECTED="b83a60a465687f7314df95c8a4a221d0"` dans `binary-integrity` | 32 caractères (MD5) comparés à une sortie `sha256sum` de 64 → le job **échoue toujours** |
| `cloudflare/pages-action@v1` | action dépréciée (remplacée par `wrangler pages deploy`) |
| `ssh -o StrictHostKeyChecking=no` dans le job de déploiement | supprime la protection contre l'homme du milieu sur le canal de déploiement |
| commentaire `// CodeQL: CSRF is not applicable…` | un commentaire ne supprime **aucune** alerte : la mise en quarantaine se fait dans l'interface GitHub, avec un motif enregistré |

Ce dépôt garde ses workflows dans `infra/github/workflows/` avec des empreintes
réelles (Sysmon `b77c0b98…`, Wazuh `d3a9f3a4…`) vérifiées par la CI et par
`tools/verify-configs.mjs`.

## A.6 SSP et playbook fournis : à ne pas signer

Le SSP proposé coche « ✅ Implemented » pour des contrôles dont l'implémentation
**n'existe pas dans ce dépôt** : Cloudflare Access et MFA côté Access (aucune
politique déployée), « immutable audit logs » dans D1 (la chaîne est en
PostgreSQL, D1 n'est pas déployé), LAPS « via GPO » (aucun GPO livré), FIPS
actif (le commutateur `-EnableFIPSMode` existe bien dans le script, mais n'a
**jamais** été appliqué : voir `scripts/meraglim/docs/AUDIT_v4.3-DEFENSE_revue.md`).

Un SSP signé sur ces bases serait une déclaration fausse devant un C3PAO. Le
modèle de ce dépôt (`docs/SSP.md`) laisse les statuts à remplir et sépare ce qui
est calculé de ce qui est déclaré.

Le playbook de réponse aux incidents proposé en anglais remplacerait celui du
dépôt, avec des contacts inventés et des appels d'API inexistants ; il a été
refusé. Les 22 pratiques organisationnelles réellement manquantes ont en
revanche été ajoutées au POA&M généré (voir `CHANGELOG.md` 2.0.2), **sans**
propriétaire ni échéance inventés.

---

## Voir aussi

Le traitement des **alertes CodeQL et Dependabot** ouvertes sur `main` (versions
installées, plages vulnérables, corrections de code, un seul filtre CodeQL
motivé) est dans **[docs/CODE-SCANNING.md](CODE-SCANNING.md)**.
