# Guide d'utilisation — MeraglimFSO v4.3-DEFENSE

> Ce guide décrit le script **livré dans ce dépôt** (`MeraglimFSO_v4.3-DEFENSE.ps1`,
> 3089 lignes, `PARSE OK` vérifié). Il ne décrit pas une version antérieure.

## 1. Ce que fait le script

Le script audite un poste Windows contre 44 contrôles techniques rattachés à
6 familles CMMC (AC, AU, CM, IA, SC, SI) et produit :

| Fichier | Contenu |
|---|---|
| `state_before-<ts>.json` | état complet avant toute modification |
| `evidence-<ts>.json` | preuves par contrôle (valeur précédente, valeur courante, détail) |
| `summary-<ts>.csv` | tableau de synthèse lisible par un auditeur |
| `cmmc-practices-<ts>.csv` | mapping optionnel (`-FullCmmcMapping`) vers les 110 pratiques |
| `report-defense.html` | rapport autonome (aucune ressource externe) |
| `journal.jsonl` | journal append-only de l'exécution |

## 2. Modes

```powershell
# Audit (défaut) : lit, ne modifie rien
.\MeraglimFSO_v4.3-DEFENSE.ps1 -Mode Audit -Profile DefenseStandard

# Apply : écrit les réglages — exige -Force
.\MeraglimFSO_v4.3-DEFENSE.ps1 -Mode Apply -Profile DefenseStandard -Force

# Simulation d'écriture (WhatIf explicite)
.\MeraglimFSO_v4.3-DEFENSE.ps1 -Mode Apply -WhatIf
```

`-Mode Apply` sans `-Force` s'arrête immédiatement avec un code 2 et un message
explicite : aucune modification n'est appliquée par accident.

## 3. Options

| Option | Effet |
|---|---|
| `-Profile <nom>` | `DefenseStandard` (défaut) ou `ServerHardened` |
| `-OutputDirectory <path>` | destination des artefacts (défaut : `C:\ProgramData\DefenseCompliance\out`) |
| `-Strict` | toute exclusion sans justification → échec |
| `-FullCmmcMapping` | génère le CSV des 110 pratiques (opt-in, plus volumineux) |
| `-FipsMode` | vérifie les algorithmes FIPS et refuse les exceptions |
| `-NonInteractive` | aucune invite (obligatoire en déploiement automatisé) |
| `-WazuhForward` | envoie le résumé au manager Wazuh via le canal agent |

## 4. Codes de sortie

| Code | Signification |
|---|---|
| 0 | Audit terminé, aucun contrôle en échec |
| 1 | Audit terminé, au moins un contrôle FAILED |
| 2 | Paramètres invalides (ou `Apply` sans `-Force`) |
| 3 | Erreur d'exécution (accès refusé, artefact non écrit) |

## 5. Ce que le script NE fait pas

* Il ne prouve pas la MFA, le contrôle physique, la formation, ni l'exercice
  de réponse aux incidents : ces éléments sont listés dans
  `notCoveredByScript` et doivent être documentés dans le SSP.
* Il ne remplace pas une évaluation C3PAO : il produit des preuves techniques.
* En mode Audit, `WOULD_CHANGE` signifie « serait appliqué en mode Apply » :
  ce n'est **pas** une conformité constatée.

## 6. En cas d'échec

```powershell
# Reprendre l'état précédent d'un contrôle (si state_before disponible)
.\MeraglimFSO_v4.3-DEFENSE.ps1 -RollbackFrom .\out\state_before-20261225-041201.json -Force
```

Le rollback est lui-même journalisé dans `journal.jsonl`.
