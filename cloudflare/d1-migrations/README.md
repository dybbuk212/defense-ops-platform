# Migrations D1

```bash
wrangler d1 create defense-edge          # crée la base, note database_id
wrangler d1 migrations apply defense-edge --local    # test hors ligne
wrangler d1 migrations apply defense-edge --remote   # production
```

Les migrations sont numérotées et appliquées dans l'ordre. Elles ne contiennent
que des données de périphérie : la conformité officielle vit dans PostgreSQL.
