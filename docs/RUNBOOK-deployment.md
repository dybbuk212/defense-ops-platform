# Runbook de déploiement — endpoint → pare-feu → SIEM

Ce document décrit l'ordre d'exploitation et les pièges vérifiés. Il corrige plusieurs
recommandations courantes qui, appliquées telles quelles, coupent un poste du SIEM ou
l'isolent complètement.

---

## 0. Les trois erreurs qui coûtent le plus cher

| Erreur | Conséquence réelle | Parade |
|---|---|---|
| Isoler la sortie vers une passerelle alors que l'agent SIEM pointe ailleurs | L'agent perd 1514/1515 : le poste disparaît du SIEM, **sans erreur côté Windows** | Le bastion doit être l'IP du manager SIEM ; sinon refus du plan (HTTP 422) |
| Installer l'agent après le durcissement | L'enregistrement (port 1515) est filtré : agent installé mais jamais enrôlé | Installer et **vérifier** l'agent avant l'application |
| Lancer `-Mode Apply` sans `-Mode Audit` préalable | Aucun `state_before-*.json` : pas de comparaison, rollback sans état de référence | Le plan refuse un `Apply` sans audit importé |

---

## 1. Séquence d'exploitation

### Étape 1 — Agent SIEM (avant tout)

```powershell
msiexec.exe /i "C:\Temp\wazuh-agent-4.x.x-1.msi" /q `
    WAZUH_MANAGER="10.0.0.50" WAZUH_REGISTRATION_SERVER="10.0.0.50"
Restart-Service WazuhSvc
Test-NetConnection -ComputerName 10.0.0.50 -Port 1514     # doit être True
```

Vérifier que l'agent apparaît **actif** côté manager avant de continuer. Sans cette
vérification, tout ce qui suit se fait à l'aveugle.

### Étape 2 — Audit (lecture seule) + dossier de preuves

```powershell
.\MeraglimFSO_v4.3-DEFENSE.ps1 -Mode Audit -Profile DefenseStandard `
    -ExtendedLogRetention -GenerateProofPackage -FullCmmcMapping
```

Attendu : code de sortie `0`, un `report-*.html`, un `evidence-*.json`, un
`state_before-*.json`, un `cmmc-practices-*.csv` à **110 lignes**, une checklist
auditeur. Importer ce dossier dans la plateforme (`node tools/import-artifacts.mjs …`).

### Étape 3 — Pré-vol de l'isolation sortante (lecture seule)

```powershell
.\MeraglimFSO_v4.3-DEFENSE.ps1 -Mode Audit -Profile DefenseStandard `
    -EnableStrictBastionRouting -BastionIP '10.0.0.50' -BastionProbePort 1514
```

Depuis la v4.3, la sonde s'exécute dans **tous** les modes et n'écrit rien. Sortie
attendue : `Pré-vol isolation sortante : bastion 10.0.0.50 joignable sur le port 1514.`
Si le message est `INJOIGNABLE`, **ne pas continuer** : en `Apply`, le contrôle refusera
de s'appliquer (c'est voulu), et avec `-Force` il isolerait le poste.

### Étape 4 — Simulation d'écriture

```powershell
.\MeraglimFSO_v4.3-DEFENSE.ps1 -Mode Apply -Profile DefenseStandard `
    -ExtendedLogRetention -GenerateProofPackage -FullCmmcMapping `
    -EnableStrictBastionRouting -BastionIP '10.0.0.50' -BastionProbePort 1514 `
    -WhatIf
```

Aucune écriture, catalogue complet exécuté. Attendu : code `0`, aucun `FAIL`, et le
message `-WhatIf détecté` en tête de sortie.

### Étape 5 — Application réelle

```powershell
.\MeraglimFSO_v4.3-DEFENSE.ps1 -Mode Apply -Profile DefenseStandard `
    -ExtendedLogRetention -GenerateProofPackage -FullCmmcMapping `
    -EnableStrictBastionRouting -BastionIP '10.0.0.50' -BastionProbePort 1514
```

**Prérequis non négociable** : une console locale, ou un accès hors bande (iLO/iDRAC),
disponible pendant l'opération. Codes de sortie : `0` (succès), `3010` (redémarrage
requis), `1` (erreur), `2` (élévation refusée).

### Étape 6 — Vérification

```powershell
Test-NetConnection -ComputerName 10.0.0.50 -Port 1514   # True attendu
Get-NetFirewallProfile | Select Name,DefaultOutboundAction   # Block sur les 3 profils
Get-NetFirewallRule | Where-Object Name -match '^MGFSO_EGRESS_' | Select Name,Action
```

Puis, côté SIEM : l'agent doit rester **actif** et remonter des événements. Une chute de
connectivité après application déclenche le filet automatique du script (`Reseau` +
`Parefeu` annulés) — vérifier le journal pour savoir si ce filet a joué.

---

## 2. Procédure de secours hors bande

À connaître **avant** l'étape 5. Le script écrit ces commandes dans
`RECOVERY_EGRESS.txt` (dossier de sortie) avant toute bascule en `Block`.

```powershell
# 1) rétablir la sortie
Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Allow

# 2) supprimer les règles d'isolation
Get-NetFirewallRule | Where-Object { $_.Name -match '^MGFSO_EGRESS_' } | Remove-NetFirewallRule

# 3) dernier recours (réinitialise la stratégie pare-feu locale)
netsh advfirewall reset

# 4) ou, si le script est encore présent :
.\MeraglimFSO_v4.3-DEFENSE.ps1 -Mode Rollback
```

---

## 3. Portée exacte des options (à ne pas surinterpréter)

| Option | Portée réelle | Ne fait pas |
|---|---|---|
| `-EnableFIPSMode` | Stratégie système `FipsAlgorithmPolicy\Enabled` (Schannel, CryptoAPI, Kerberos AES, BitLocker) | Ne certifie pas la conformité FIPS 140 d'un produit ; sans effet sur OpenSSL/Java embarqués ; interdit RC4 (risque Kerberos) |
| `-EnableForcedProxy` | Proxy machine WinINET / WinHTTP / .NET | N'arrête pas un binaire en TCP brut ; n'est pas une mesure d'application |
| `Certificate_Revocation_WININET` | Révocation côté WinINET | Ne force pas OCSP/CRL pour toutes les piles TLS |
| `-EnableStrictBastionRouting` | `DefaultOutboundAction=Block` + règles minimales (bastion, DNS 53 UDP/TCP, DHCP, DC si joint) | N'est pas « un clic » : refuse si le bastion ne répond pas ; ne remplace pas un filtrage périmétrique |

---

## 4. Cas particulier : poste joint au domaine

- L'isolation autorise 88/123/389/445/636/3268 vers l'adresse du DC déduite du domaine.
  Si la résolution échoue, le script journalise un avertissement **et l'authentification
  peut rompre au redémarrage** : vérifier avant, ou ne pas activer l'isolation.
- FIPS interdit RC4 : valider les types de chiffrement Kerberos avec l'équipe AD.
- Un poste sans accès au DC au moment de l'application produira un écart
  `Time_Source_NTP` (contrôle conditionné à `NotDomainJoined`).

---

## 5. Cycle d'exploitation

| Fréquence | Action |
|---|---|
| À chaque changement de configuration | Audit + import, comparaison avec le run précédent (`data/derived/runs.json`) |
| Hebdomadaire | Relecture du POA&M (`/api/poam`), réaffectation des propriétaires |
| Mensuel | Vérification de l'intégrité du journal d'audit (`/api/audit/verify`) et export du `head` de chaîne vers un support WORM |
| Trimestriel | Rejeu du runbook sur un poste pilote, y compris la procédure de secours |
| Annuel | Audit externe : checklist auditeur (20 vérifications) rejouée en direct, pas seulement montrée |
