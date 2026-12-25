# Plan de sécurité du système (modèle)

> **Ce fichier est un modèle.** Le SSP opposable est celui que produit
> `POST /api/reports/generate {"type":"ssp"}` : il est généré à partir des
> preuves importées, horodaté et tracé dans la chaîne d'audit. Ce document
> explique comment le remplir, pas ce qu'il faut y écrire.

## 1. Identification

| Champ | Source | Exemple |
|---|---|---|
| Organisation | `REPORT_ORG_NAME` | Acme Defense SARL |
| Système | nom du déploiement | plateforme de conformité défense |
| Référentiel | fixe | CMMC 2.0 niveau 2, NIST SP 800-171 r2 |
| Exécution de référence | `runId` importé | `3125cf39` |
| Script et version | artefact | `MeraglimFSO` 4.3.0-DEFENSE |

## 2. Périmètre et limites

Le périmètre outillé couvre **44 contrôles techniques** rattachés à 6 familles
(AC, AU, CM, IA, SC, SI). Les familles AT, IR (exercices), MA, MP, PE, PS, RA,
CA sont **partiellement ou pas couvertes** par l'outillage.

À déclarer explicitement dans le SSP :

* la MFA dépend d'un fournisseur d'identité externe (aucun attribut LDAP ne la prouve) ;
* le contrôle physique (PE) est hors périmètre logiciel ;
* la formation (AT) relève des RH et doit être tracée séparément ;
* l'exercice de réponse aux incidents (IR.L2-3.6.3) exige une session réelle ;
* les médias hors site (MP.L2-3.8.4) sont une procédure organisationnelle.

## 3. Résultats à l'instant T (exemple issu du jeu de démonstration)

| Indicateur | Valeur | Lecture |
|---|---|---|
| Score de conformité | 15,0 % | 6 contrôles PASS sur 40 évalués |
| WOULD_CHANGE | 34 | remédiables par `-Mode Apply`, non constatés |
| FAILED | 0 | aucun contrôle en échec dur |
| SKIPPED | 4 | matériel absent (TPM, périphériques) |
| Pratiques couvertes | 8 / 110 | 20 avec écart, 82 inconnues |

⚠️ **Un score de mode Audit n'est pas un score de certification.** Les
`WOULD_CHANGE` décrivent ce que le script *appliquerait*, pas ce qui est en place.

## 4. Structure imposée du rapport généré

1. Périmètre
2. Résultat de l'évaluation (tableau chiffré)
3. Couverture par famille CMMC
4. Pratiques couvertes
5. Pratiques avec écart
6. Plan d'action et jalons (POA&M)
7. Éléments non vérifiés par l'outillage
8. Déclaration (nombre de preuves hachées)

Les sections 3 à 6 sont calculées ; les sections 7 et 8 sont dérivées de la
configuration et du nombre de fichiers de preuve. Aucune section n'est remplie
à la main dans le PDF.

## 5. Ce que l'auditeur C3PAO doit pouvoir vérifier

| Affirmation | Preuve fournie |
|---|---|
| « les journaux sont centralisés » | règle Wazuh 100100+ et `ossec.conf.template` |
| « les preuves ne sont pas modifiables » | `verify()` + trigger PostgreSQL + test d'intégration |
| « le score affiché est calculé, pas déclaré » | `computeConformity()` et test unitaire |
| « une isolation est réversible » | jetons `isolation_tokens` + rollback testé en dry-run |
| « l'IA n'exécute rien » | garde-fous + absence d'appel sortant depuis `ai.service` |
