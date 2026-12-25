# Contribuer

## 1. Règle numéro un

**Ne jamais affirmer qu'une chose fonctionne sans l'avoir exécutée.** Une
documentation qui dit « validé » sans trace de commande est un bug de
documentation, pas une preuve.

Conséquence pratique : toute affirmation de la forme « vérifié », « testé »,
« conforme » doit être accompagnée de la commande reproductible ou du test qui
la soutient.

## 2. Mise en route

```bash
npm run install:all
cp .env.example .env
# démarrer PostgreSQL, puis :
npm run migrate && npm run seed
npm run check          # typecheck + tests unitaires
npm --prefix backend test
```

## 3. Avant de proposer une modification

| Étape | Commande | Bloquant |
|---|---|---|
| types backend | `npm --prefix backend run typecheck` | oui |
| types frontend | `npm --prefix frontend run typecheck` | oui |
| tests unitaires | `npm test` | oui |
| tests d'intégration | `npm run test:integration` (base requise) | oui en CI |
| dépendances | `npm run audit:all` (0 avis exigé) | oui |
| config (JSON/XML/empreintes) | `node tools/verify-configs.mjs` | oui |
| PowerShell | `npm run verify:powershell` (pwsh requis) | oui si `.ps1` touché |
| workers | `npx tsc --noEmit` dans le worker concerné | oui si `cloudflare/` touché |

## 4. Conventions de code

* TypeScript `strict: true`, `noUncheckedIndexedAccess: true`.
* Aucune dépendance ajoutée sans justification écrite dans la PR : ce dépôt
  revendique un socle minimal et auditable.
* Les messages d'erreur exposés au client sont en français et en **codes
  stables** (`MFA_REQUIRED`, `DRY_RUN_LOCKED`, `PATH_NOT_ALLOWED`).
* Toute écriture en base passe par la chaîne d'audit si elle modifie une preuve.

## 5. Sécurité

* Jamais de secret dans un fichier versionné, un test, ou un fixture.
* Toute action destructive doit être : opt-in, bornée, réversible, tracée.
* Une PR qui ajoute une sortie réseau non authentifiée doit expliquer pourquoi.

## 6. Commits

Format : `type(scope): message` — types : `feat`, `fix`, `docs`, `test`,
`refactor`, `chore`, `security`.

Exemple : `fix(traffic): borne la durée d'isolation à 3600 s`

## 7. Signaler un problème de sécurité

Voir [SECURITY.md](SECURITY.md) — ne pas ouvrir d'issue publique.
