# Plan d'action et jalons (POA&M)

**{{org}}** — généré le {{generatedAt}} — exécution {{runId}}

| ID | Faiblesse | Pratique | Sévérité | Propriétaire | Statut | Échéance | Avancement |
|---|---|---|---|---|---|---|---|
{{poamRows}}

## Éléments en retard
{{overdueList}}

## Pratiques non adressables par l'outillage ({{orgGapCount}})

Ces pratiques ne peuvent pas être prouvées par un script d'audit de poste. Elles
sont donc listées **sans propriétaire ni échéance** : ces deux champs doivent
être renseignés par l'organisation avant soumission à un C3PAO. Un outil qui
remplirait ces colonnes à votre place inventerait une preuve.

{{orgGapTable}}

## Règles de gestion
1. Tout élément doit avoir un propriétaire nommé et une échéance (CA.L2-3.12.2).
2. Un élément « Closed » exige une preuve de remédiation importée et hachée.
3. Les éléments de sévérité High non clos à J+30 sont escaladés au RSSI.
