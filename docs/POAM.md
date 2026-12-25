# Plan d'action et jalons (POA&M)

## 1. Règles de gestion appliquées par la plateforme

| Règle | Implémentation | Vérifiable par |
|---|---|---|
| tout élément a un propriétaire nommé | `poam_items.owner NOT NULL` | `GET /api/audit/poam` |
| tout élément a une échéance | `due_date` (défaut J+30) | rapport POA&M |
| un élément clos exige une preuve | `status='Closed'` + note de remédiation | journal d'audit |
| les retards sont visibles | `overdue` calculé, jamais masqué | tableau de bord |
| la mise à jour est tracée | `audit_log` (PATCH /api/audit/poam/:id) | `/api/audit/chain` |

## 2. Cycle de vie

```
Open → InProgress → Mitigated → Closed
  │         │
  └─────────┴──→ Accepted (risque accepté, décision du RSSI)
```

`Accepted` est volontairement distinct de `Closed` : un risque accepté n'est
pas une remédiation, et le rapport l'affiche séparément.

## 3. Priorisation recommandée

1. **Sévérité High dont la remédiation est automatisable** (`WOULD_CHANGE`) :
   un `-Mode Apply` planifié suffit → gain de score immédiat.
2. **Échéances dépassées**, quelle que soit la sévérité : un POA&M en retard
   bloque la fenêtre de certification.
3. **Sévérité High non automatisable** (MFA, contrôle physique) : décision
   d'investissement, propriétaire DSI.
4. **Medium/Low** : regroupés par famille pour limiter les fenêtres de
   changement.

## 4. Escalade

| Condition | Action | Délai |
|---|---|---|
| High non clos | escalade RSSI | J+30 |
| élément en retard | notification `warning` + revue hebdomadaire | immédiat |
| rollback d'isolation en échec | notification `critical` | immédiat |
| chaîne d'audit rompue | gel des rapports + enquête | immédiat |

## 5. Export

```bash
curl -s -X POST localhost:4000/api/reports/generate \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"type":"poam","format":"csv"}' | jq
```

Colonnes CSV : `id, titre, pratique, severite, proprietaire, statut, echeance, avancement`.
