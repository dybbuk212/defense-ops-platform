# Runbook — sauvegarde et restauration

## 1. Ce qu'il faut sauvegarder

| Élément | Criticité | Fréquence | Rétention |
|---|---|---|---|
| base PostgreSQL (`audit_log` inclus) | vitale | quotidienne | 90 j + 1 mensuelle 12 mois |
| `REPORTS_DIR` (PDF/CSV générés) | importante | quotidienne | 90 j |
| `keys/ota-signing.pem` | critique | hors ligne | chiffrée, coffre |
| `.env` (secrets) | critique | hors ligne | coffre, jamais en Git |
| artefacts `out/` des postes | preuve | à chaque audit | 90 j minimum (AU.L2-3.3.8) |

## 2. Sauvegarde

```bash
STAMP=$(date +%F-%H%M)
pg_dump --format=custom --no-owner --file="/backup/defense-$STAMP.dump" "$DATABASE_URL"
sha256sum "/backup/defense-$STAMP.dump" > "/backup/defense-$STAMP.dump.sha256"
tar czf "/backup/reports-$STAMP.tar.gz" -C "$REPORTS_DIR" .
```

⚠️ **Le dump contient la chaîne d'audit.** Sa restauration avec une autre
`AUDIT_HMAC_KEY` rendra la chaîne invérifiable : conservez la clé qui a servi
à écrire les entrées, séparément du dump.

## 3. Restauration complète

```bash
createdb defense_restore
pg_restore --no-owner --dbname defense_restore "/backup/defense-$STAMP.dump"
psql defense_restore -c "select count(*) from audit_log;"
psql defense_restore -c "select version from schema_migrations order by version;"
```

Puis pointer l'API sur `defense_restore` et vérifier :

```bash
curl -s localhost:4000/api/health | jq '{status, auditChain, database}'
curl -s localhost:4000/api/audit/chain -H "authorization: Bearer $TOKEN" | jq '{valid,count,head}'
```

`valid: true` **et** un `head` identique à celui d'avant la restauration =
restauration réussie.

## 4. Restauration partielle (une table)

```bash
pg_restore --no-owner --data-only --table=poam_items --dbname defense "/backup/defense-$STAMP.dump"
```

⚠️ Ne restaurez jamais `audit_log` partiellement : cela romprait la séquence.
Si vous devez le faire, la chaîne sera déclarée rompue (comportement correct)
et il faut documenter l'opération dans le journal de changement.

## 5. Test de restauration (obligatoire, trimestriel)

| Étape | Résultat attendu | Date du dernier test |
|---|---|---|
| restaurer dans une base jetable | `pg_restore` code 0 | à planifier |
| démarrer l'API sur cette base | `/api/health` = ok | à planifier |
| vérifier la chaîne | `valid: true`, même `head` | à planifier |
| générer un rapport | PDF > 1 Ko | à planifier |

⚠️ **Aucun test de restauration n'a été exécuté dans cet environnement** : il
n'y a pas de sauvegarde de production. Le runbook est écrit pour être exécuté,
pas pour attester d'un test passé.
