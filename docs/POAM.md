# POA&M — comment il est dérivé, et ce qu'il ne remplace pas

## 1. Origine des entrées

`data/derived/poam.json` est produit par `tools/import-artifacts.mjs`, à partir de deux
sources uniquement :

| Source | Ce qui devient une action | Nombre (jeu de démonstration) |
|---|---|---|
| `summary-*.csv` — colonnes `Result`, `Detail`, `Severity` | tout contrôle `WOULD_CHANGE` ou `FAIL` | 34 |
| `cmmc-practices-*.csv` — colonne `Status` | toute pratique `Non outillé par ce script` | 55 |

Aucune entrée n'est saisie à la main, aucune n'est inventée : si un contrôle n'apparaît
pas dans le rapport du script, il n'apparaît pas dans le POA&M.

## 2. Échéances

L'échéance est **calculée** depuis la sévérité du contrôle, puis ajustée par l'ISSO :

| Sévérité | Échéance par défaut | Justification |
|---|---|---|
| `High` | J+30 | exposition directe de la CUI |
| `Medium` | J+90 | écart de durcissement sans exposition immédiate |
| `Low` | J+180 | hygiène |
| Pratique non outillée | J+180 | nécessite un projet (GPO, MDM, procédure) |

Ces valeurs sont un point de départ, pas une politique : un POA&M contractuel fixe ses
propres échéances et son propre propriétaire.

## 3. Structure d'une entrée

```json
{
  "id": "POAM-0007",
  "source": "control",
  "weakness": "SMB1_Removed : Serait appliqué en mode Apply.",
  "controlId": "SMB1_Removed",
  "nist800171": "3.4.6,3.13.1",
  "cmmc": "CM.L2-3.4.6, SC.L2-3.13.1",
  "severity": "High",
  "currentState": "…",
  "owner": "ISSO",
  "status": "Open",
  "dueDays": 30
}
```

## 4. Ce que ce POA&M ne fait pas

- Il **ne décrit pas un risque accepté** : l'acceptation est une décision humaine tracée
  ailleurs (registre des risques, comité).
- Il **ne contient aucune mesure compensatoire** : à rédiger au cas par cas.
- Il **ne couvre pas** les 27 pratiques organisationnelles (3.2, 3.6, 3.7, 3.9, 3.10,
  3.11, 3.12) : elles ne relèvent pas d'un script de poste.
- Il **ne vaut pas** plan d'action C3PAO : il fournit la liste des écarts techniques à
  intégrer dans le document contractuel.

## 5. Cycle de vie recommandé

1. **Générer** — après chaque `-Mode Audit` importé.
2. **Qualifier** — l'ISSO confirme la sévérité et le propriétaire.
3. **Corriger** — nouvelle exécution + import : l'action disparaît du fichier parce que
   le contrôle passe de `WOULD_CHANGE` à `APPLIED` ou `PASS`. La disparition est la preuve.
4. **Archiver** — conserver les POA&M successifs : la trajectoire (nombre d'écarts ouverts
   dans le temps) est ce qu'un auditeur regarde, pas un instantané.
