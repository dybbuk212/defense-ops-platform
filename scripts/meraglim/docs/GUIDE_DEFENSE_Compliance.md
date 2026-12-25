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

# Apply : écrit réellement les réglages
.\MeraglimFSO_v4.3-DEFENSE.ps1 -Mode Apply -Profile DefenseStandard

# Simulation d'écriture : -WhatIf est honoré ($WhatIfPreference), rien n'est écrit
.\MeraglimFSO_v4.3-DEFENSE.ps1 -Mode Apply -WhatIf
```

**`-Force` n'est pas un garde-fou de `Apply`.** Il n'existe aucune exigence de
`-Force` pour passer en `Apply` : le script écrit dès que `-Mode Apply` est
demandé (hors `-WhatIf`). `-Force` ne sert qu'à deux choses, toutes deux
explicites dans le code :

1. passer outre l'**absence de réglages Defender** quand un antivirus tiers est
   détecté (sinon `throw` : réglages Defender ignorés pour éviter un conflit) ;
2. passer outre le **refus d'isolation sortante** quand le bastion ne répond
   pas sur les ports sondés (sans `-Force`, le script refuse d'isoler le poste).

Les autres modes : `-Mode Rollback` (retour arrière depuis l'état enregistré) et
`-Mode SelfTest` (autotest du moteur de contrôles).

## 3. Options

Les noms ci-dessous sont **ceux du bloc `param()`** du script. Un nom inventé —
`OutputDirectory`, `NonInteractive`, `FipsMode`, `Strict`, `WazuhForward` — fait
échouer PowerShell avant la première ligne exécutée (`A parameter cannot be found
that matches parameter name`). Ces cinq-là figuraient dans une version antérieure
de ce guide : elles ont été retirées, et un test vérifie désormais que chaque
drapeau documenté existe réellement. Le test `backend/tests/unit/deploy-plan.test.ts`
vérifie que ce guide et le bloc `param()` restent alignés.

| Option | Effet |
|---|---|
| `-Mode <Audit\|Apply\|Rollback\|SelfTest>` | mode d'exécution (défaut `Audit`) |
| `-HardeningProfile <nom>` (alias `-Profile`) | `DefenseStandard` (défaut), `DefenseHighSecurity`, `DefenseAirGapped`, `DefenseKiosk`, `Minimal`, `Workstation`, `Laptop`, `HighSecurity`, `Server`, `AirGapped`, `Kiosk` |
| `-ComplianceFramework <nom>` | `NIST800171` (défaut), `CMMC2`, `CMMC3`, `DoDSTIG`, `CIS`, `All` |
| `-OutputRoot <chemin>` | racine des artefacts (défaut interne : dossier de travail du script) |
| `-GenerateProofPackage` | produit le ZIP de preuves |
| `-FullCmmcMapping` | génère le CSV des 110 pratiques (plus volumineux) |
| `-ExtendedLogRetention` | journaux 2 Go (Security) / 256 Mo (autres) |
| `-EnableFIPSMode` (v4.3) | politique FIPS 140-2/3 ; redémarrage requis |
| `-EnableForcedProxy` + `-ProxyServer` + `-ProxyPort` (v4.3) | proxy système WinINET/WinHTTP/.NET |
| `-EnableStrictBastionRouting` + `-BastionIP` + `-BastionProbePort` (v4.3) | isolation sortante ; sonde préalable du bastion et `RECOVERY_EGRESS.txt` |
| `-EnableIPsecVerification` (v4.3) | vérifie IPsec au lieu de le supposer |
| `-SysmonMode <Minimal\|HighFidelity>` · `-InstallSysmon` · `-SysmonPath` | télémétrie Sysmon |
| `-AsrMode` · `-DefenderMode` (`Audit\|Block`) · `-NtlmMode` (`Off\|Audit\|Block`) | modes des protections |
| `-EnableBitLocker` · `-BitLockerEscrow <EntraID\|AD\|None>` | chiffrement de volume et dépôt de clé |
| `-EnableUsbLock` · `-DenyUnencryptedRemovable` | maîtrise des supports amovibles |
| `-BlockOutboundLegacy` · `-BlockInboundIcmp` · `-DisableRdp` · `-DisableNetBios` · `-DisableWindowsScriptHost` · `-DisableHibernation` | durcissement réseau et surface |
| `-EnableBitLockerPreBootPin` | PIN avant démarrage (sans TPM : à manier avec précaution) |
| `-StrictSmokeTest` | test de fumée strict en fin d'exécution |
| `-SkipPhase <liste>` · `-StateFile <chemin>` | sauter des phases, choisir le fichier d'état |
| `-NoRestorePoint` · `-NoReboot` · `-Force` | exceptions explicites |

Le contrôle `Certificate_Revocation_WININET` (révocation WinINET/WinHTTP) est
**toujours évalué** : il n'a pas de commutateur, et sa portée est limitée aux
piles qui utilisent le proxy système.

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
