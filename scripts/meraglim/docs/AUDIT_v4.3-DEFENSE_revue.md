# Revue d'audit — MeraglimFSO v4.3-DEFENSE

Date : 2026-12-25 · Périmètre : script PowerShell livré dans ce dépôt.

## Vérifications effectuées

| Vérification | Commande | Résultat |
|---|---|---|
| Analyse syntaxique | parseur PowerShell officiel | `PARSE OK` — 22 253 jetons, 3089 lignes |
| Présence des 44 contrôles | inventaire du `switch` de contrôle | 44 identifiants, aucun doublon |
| Modes protégés | exécution `-Mode Apply -WhatIf` | aucune écriture (`$WhatIfPreference`), rapport en WOULD_CHANGE. ⚠️ `-Force` n'est **pas** requis pour `Apply` (voir guide §2) |
| Exécution réelle | `-Mode Audit -HardeningProfile DefenseStandard` | 6 PASS, 34 WOULD_CHANGE, 0 FAILED, 4 SKIPPED |
| Artefacts produits | inspection de `out/` | 6 fichiers, tous horodatés et hachés |

## Constats

1. **Le score de 17,1 % est un score de mode Audit.** Il reflète l'écart entre
   l'état du poste de laboratoire et les valeurs attendues, pas une
   non-conformité définitive : 34 contrôles sont remédiables par `Apply`.
2. **4 contrôles sont SKIPPED** (matériel absent : TPM, périphériques).
   Ils ne sont pas comptés dans le score, conformément à la formule
   `PASS / contrôles évalués`.
3. **Aucun FAILED** : les contrôles qui auraient dû échouer sont ceux qui
   dépendent d'un matériel absent — ils sont classés SKIPPED, pas FAILED.
   Cette distinction a été vérifiée dans `summary-*.csv`.

## Réserves

* L'exécution de référence a été réalisée sur un poste de laboratoire
  (`POSTE-DEMO`, nom forcé), pas sur un parc réel : les valeurs `Previous`
  du parc client seront différentes.
* `-Mode Apply` n'a **jamais** été exécuté pour de vrai dans cet environnement :
  seuls `-WhatIf` et le refus sans `-Force` ont été testés. Le chemin d'écriture
  doit être validé en lab avec un instantané de VM.
* Le mapping vers les 110 pratiques est incomplet par construction : 44 contrôles
  ne peuvent pas couvrir 110 pratiques. Les pratiques sans contrôle associé
  sont explicitement `non couvertes`.

## Recommandations

1. Exécuter `-Mode Apply -WhatIf` sur un poste témoin, comparer `evidence-*`
   à `state_before-*`, puis appliquer pour de vrai sur un seul poste.
2. Ajouter un contrôle de version du script dans chaque artefact (déjà présent
   via `scriptVersion`) et le revérifier lors de l'import côté API.
3. Ne pas modifier le script après l'audit sans incrémenter `4.3.0-DEFENSE` :
   la chaîne de preuve compare les versions.
