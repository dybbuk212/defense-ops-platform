# pfSense

| Fichier | Rôle |
|---|---|
| `config.xml.template` | gabarit de configuration (interfaces, alias, règles, Unbound) |
| `suricata-rules.yaml` | règles Suricata locales, annotées par pratique CMMC |

## Procédure d'isolation d'un poste

1. Le backend appelle `POST /api/traffic/isolate` (dry-run par défaut).
2. En mode réel : création de l'alias `ISO_HOST_<ip>` puis de la règle de blocage.
3. Un jeton de rollback est journalisé (`isolation_tokens`) avec une échéance.
4. L'ordonnanceur annule l'isolation à l'échéance ; toute annulation en échec
   déclenche une notification `critical`.

**Récupération manuelle si le rollback automatique échoue :**

```bash
# 1. lister les jetons encore actifs
psql "$DATABASE_URL" -c "select id, host(ip), expires_at from isolation_tokens where rolled_back_at is null;"
# 2. supprimer la règle et l'alias côté pfSense (interface web ou API)
curl -sk -X DELETE -H "Authorization: $PFSENSE_API_KEY" \
  "https://10.0.0.1/api/v2/firewall/rules/<id>"
curl -sk -X DELETE -H "Authorization: $PFSENSE_API_KEY" \
  "https://10.0.0.1/api/v2/firewall/aliases/<id>"
curl -sk -X POST -H "Authorization: $PFSENSE_API_KEY" "https://10.0.0.1/api/v2/firewall/apply"
```

⚠️ Aucune de ces commandes n'a été exécutée contre un pfSense réel dans le
cadre de ce dépôt : les chemins suivent la documentation de l'API v2, mais la
validation doit se faire en lab, avec une console série ouverte.
