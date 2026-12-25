# MeraglimFSO v4.3-DEFENSE — notice d'utilisation

Script unique, autonome, aucune dépendance : durcissement d'un poste Windows pour la
protection de la CUI (NIST SP 800-171 Rev 2 / CMMC Niveau 2).

- **3089 lignes**, `PARSE OK` (AST), testé par `-Mode SelfTest`
- **59 contrôles au maximum** (44 au catalogue par défaut, 43 en `DefenseStandard`)
- 15 règles ASR, matrice de 110 pratiques CMMC générée depuis un décompte vérifié

## Modes

| Mode | Effet | Écritures |
|---|---|---|
| `Audit` (défaut) | mesure + rapport + preuves | aucune |
| `Apply` | applique les contrôles applicables | oui (sauf `-WhatIf`) |
| `Rollback` | restaure `state_before-*.json` | oui |
| `SelfTest` | valide catalogue + moteur de score | aucune |

## Exemples

```powershell
# Audit complet avec dossier de preuves et matrice 110 pratiques
.\MeraglimFSO_v4.3-DEFENSE.ps1 -Mode Audit -Profile DefenseStandard `
    -ExtendedLogRetention -GenerateProofPackage -FullCmmcMapping

# Cryptographie validée + proxy machine (opt-in)
.\MeraglimFSO_v4.3-DEFENSE.ps1 -Mode Apply -EnableFIPSMode `
    -EnableForcedProxy -ProxyServer 10.0.0.50 -ProxyPort 3128

# Isolation sortante vers le bastion — sonde pré-vol OBLIGATOIRE
.\MeraglimFSO_v4.3-DEFENSE.ps1 -Mode Audit -Profile AirGapped `
    -EnableStrictBastionRouting -BastionIP 10.0.0.50 -BastionProbePort 1514

# Retour arrière
.\MeraglimFSO_v4.3-DEFENSE.ps1 -Mode Rollback
```

## Codes de sortie

| Code | Sens |
|---|---|
| `0` | succès |
| `1` | erreur / échec de contrôle bloquant |
| `2` | élévation administrateur refusée |
| `3010` | succès avec redémarrage requis |

## Portée exacte des options (ne pas surinterpréter)

| Option | Portée réelle | Ne fait pas |
|---|---|---|
| `-EnableFIPSMode` | `FipsAlgorithmPolicy\Enabled=1`, redémarrage requis | ne certifie pas FIPS 140 ; sans effet sur OpenSSL/Java ; interdit RC4 (Kerberos) |
| `-EnableForcedProxy` | proxy machine WinINET/WinHTTP/.NET | n'arrête pas un binaire en TCP brut |
| `Certificate_Revocation_WININET` | révocation côté WinINET | ne force pas OCSP/CRL pour toutes les piles TLS |
| `-EnableStrictBastionRouting` | `DefaultOutboundAction=Block` + règles minimales | refuse si le bastion est injoignable ; ne remplace pas un filtrage périmétrique |

## Avertissements

- L'isolation sortante peut couper un poste : sonde bloquante, `RECOVERY_EGRESS.txt`
  écrit avant la bascule, retour arrière restauré depuis l'état capturé.
- Le chemin d'écriture réel (`-Mode Apply` sans `-WhatIf`) **n'a pas été exécuté sur
  Windows** lors de la validation : le tester d'abord sur un poste isolé, avec un accès
  hors bande disponible.
- BitLocker refuse de s'appliquer sans séquestre de clé déclaré : c'est volontaire.
