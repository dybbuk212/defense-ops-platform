# Plan de sécurité du système (SSP)

**Organisation :** {{org}}  
**Système :** plateforme de conformité défense ({{host}})  
**Version du référentiel :** CMMC 2.0 niveau 2 / NIST SP 800-171 r2  
**Généré le :** {{generatedAt}}  
**Exécution de référence :** {{runId}} (script {{scriptVersion}})

## 1. Périmètre

Le périmètre couvre {{agentsActive}} poste(s) actif(s) supervisé(s) par Wazuh et {{practicesTotal}} pratique(s) CMMC évaluées par le script MeraglimFSO. Les systèmes hors périmètre sont listés dans la section 7.

{{coverageStatement}}

## 2. Résultat de l'évaluation

| Indicateur | Valeur |
|---|---|
| Score de conformité | {{conformityScore}} % |
| Contrôles évalués | {{controlsEvaluated}} |
| Conformes (PASS) | {{pass}} |
| Remédiables (WOULD_CHANGE) | {{wouldChange}} |
| Non conformes (FAILED) | {{failed}} |
| Ignorés (SKIPPED) | {{skipped}} |

## 3. Couverture par famille

{{familiesTable}}

## 4. Pratiques couvertes

{{practicesCovered}}

## 5. Pratiques avec écart

{{practicesGap}}

## 6. Plan d'action et jalons (POA&M)

{{poamTable}}

## 7. Éléments non vérifiés par l'outillage

{{notCovered}}

Pratiques organisationnelles non adressables par l'outillage ({{orgGapCount}}) — chacune exige une politique ou une preuve organisationnelle explicite ; le responsable et l'échéance sont à renseigner avant soumission :

{{orgGapTable}}

## 8. Déclaration

Ce document est généré automatiquement à partir des preuves importées ({{evidenceCount}} fichier(s) haché(s)). Il ne remplace pas une évaluation C3PAO : les éléments marqués « non vérifiés » doivent être documentés manuellement avant toute soumission.
