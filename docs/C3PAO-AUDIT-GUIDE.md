# Guide de préparation à l'audit C3PAO

## 1. Ce que la plateforme fournit à l'auditeur

| Livrable | Commande | Emplacement |
|---|---|---|
| SSP chiffré | `POST /api/reports/generate {"type":"ssp","format":"pdf"}` | `REPORTS_DIR/AAAA-MM-JJ/` |
| POA&M | `{"type":"poam","format":"csv"}` | idem |
| Synthèse exécutive | `{"type":"executive","format":"pdf"}` | idem |
| Preuves techniques | import du dossier `out/` du script | `assessment_results` + `evidence_files` |
| Preuve d'intégrité | `GET /api/audit/chain` | chaîne HMAC + ancres périodiques |

## 2. Entretien d'ouverture : trois phrases à pouvoir démontrer

1. « Le score que vous voyez est calculé à partir des preuves importées ; voici
   la requête SQL et le test unitaire qui l'imposent. »
2. « Nos journaux sont inaltérables au niveau base : le trigger refuse toute
   modification, et chaque entrée contient le hash de la précédente. »
3. « Aucune action destructive n'est possible sans MFA, sans justification
   écrite, et sans rollback programmé. »

## 3. Ce que l'auditeur va challenger

| Question probable | Réponse honnête | Ne dites pas |
|---|---|---|
| « 15 % de conformité ? » | mode Audit : 34 contrôles remédiables non appliqués | « c'est un problème de mesure » |
| « Où est la MFA ? » | fournisseur d'identité externe, non observable par le script | « incluse dans le score » |
| « Exercice de réponse à incident ? » | non réalisé, planifié (voir POA&M) | « couvert par les playbooks » |
| « Le rapport est-il signé ? » | tracé dans la chaîne d'audit ; signature externe à ajouter | « signé cryptographiquement » |
| « Preuves de contrôle physique ? » | hors périmètre outillé, documentation séparée | « non applicable » |

## 4. Écarts assumés et documentés

* 82 pratiques sur 110 sont **inconnues** du mapping (aucun contrôle associé).
  Le rapport les compte comme non couvertes, jamais comme conformes.
* Les contrôles `SKIPPED` (4) ne sont pas dans le score : la formule est
  `PASS / contrôles évalués`, conformément au script.

## 5. Préparation logistique

```bash
# 1. geler une exécution de référence
psql "$DATABASE_URL" -c "select run_id, host, generated_at from assessments order by generated_at desc limit 1;"
# 2. ancrer la chaîne
curl -s -X POST localhost:4000/api/audit/chain/anchor -H "authorization: Bearer $TOKEN" | jq
# 3. générer les trois rapports
for t in ssp poam executive; do
  curl -s -X POST localhost:4000/api/reports/generate -H "authorization: Bearer $TOKEN" \
    -H 'content-type: application/json' -d "{\"type\":\"$t\",\"format\":\"pdf\"}" | jq -r .path
done
# 4. vérifier l'intégrité une dernière fois
curl -s localhost:4000/api/audit/chain -H "authorization: Bearer $TOKEN" | jq '{valid,count,mode}'
```

## 6. Après l'audit

Les constats de l'auditeur doivent devenir des éléments POA&M avec propriétaire
et échéance — pas un document Word séparé. C'est la seule façon de garder une
traçabilité unique entre constat, remédiation et preuve.
