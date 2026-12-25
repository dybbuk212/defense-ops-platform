# Checklist auditeur — POSTE-DEMO

Généré par MeraglimFSO 4.3.0-DEFENSE le 2026-12-25 04:23 (RunId 3125cf39).

Ce document ne remplace pas le SSP ni le POA&M : il sert à **rejouer devant l auditeur**
les vérifications qui fondent chaque affirmation du rapport.

## Pièces du dossier

- Rapport HTML : `report-20261225-042301.html`
- Preuves JSON : `evidence-20261225-042301.json`
- Synthèse CSV : `summary-20261225-042301.csv`
- Snapshot avant modification : `state_before-defense-*.json`
- Journal d exécution : `journal.jsonl`
- Politique d audit initiale : `auditpol_before.csv`

## Vérifications à rejouer (PowerShell élevé)

### BitLocker — exigence 3.13.11 / SC.L2-3.13.11

```powershell
manage-bde -status C:
```
*Attendu :* Conversion Status = Fully Encrypted ; Encryption Method = XTS-AES 256 ; Key Protectors = TPM (+PIN si activé) et Recovery Password

### TPM + Secure Boot — exigence 3.13.16 / SC.L2-3.13.16

```powershell
Get-Tpm | Select TpmPresent,TpmReady ; Confirm-SecureBootUEFI
```
*Attendu :* TpmPresent = True, TpmReady = True, Confirm-SecureBootUEFI = True (sinon : écart matériel à documenter au POA&M)

### Chiffrement XTS imposé — exigence 3.13.11 / SC.L2-3.13.11

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\FVE' | Select EncryptionMethodWithXtsOs,EncryptionMethodWithXtsFdv
```
*Attendu :* EncryptionMethodWithXtsOs = 7 (XTS-AES 256)

### Defender temps réel + cloud — exigence 3.14.1 / SI.L2-3.14.1

```powershell
Get-MpComputerStatus | Select RealTimeProtectionEnabled,AntivirusEnabled ; (Get-MpPreference).MAPSReporting
```
*Attendu :* RealTimeProtectionEnabled = True ; MAPSReporting = 2 (Advanced)

### ASR + Network Protection — exigence 3.14.6 / SI.L2-3.14.6

```powershell
(Get-MpPreference).AttackSurfaceReductionRules_Ids ; (Get-MpPreference).AttackSurfaceReductionRules_Actions ; (Get-MpPreference).EnableNetworkProtection
```
*Attendu :* 15 GUID ; actions 1 (Block) ou 2 (Audit) ; EnableNetworkProtection = 1 ou 2

### LAPS — exigence 3.5.7 / IA.L2-3.5.7

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS' -ErrorAction SilentlyContinue ; Get-LapsADPassword -Identity (hostname) -AsPlainText
```
*Attendu :* BackupDirectory = 1 ou 2 ; un mot de passe est retourné depuis l annuaire

### Politique d audit — exigence 3.3.1 / AU.L2-3.3.1

```powershell
auditpol /get /category:*
```
*Attendu :* Création de processus, Ouverture de session, Gestion des comptes : Succès et échec

### Journalisation PowerShell — exigence 3.3.2 / AU.L2-3.3.2

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' ; Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents 1
```
*Attendu :* EnableScriptBlockLogging = 1 ; événements 4104 présents

### Source de temps — exigence 3.3.7 / AU.L2-3.3.7

```powershell
w32tm /query /status
```
*Attendu :* Source synchronisée (domaine ou NTP déclaré), décalage faible

### TLS 1.0/1.1 désactivés — exigence 3.13.8 / SC.L2-3.13.8

```powershell
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server'
```
*Attendu :* Enabled = 0, DisabledByDefault = 1 (idem TLS 1.1)

### Suites de chiffrement — exigence 3.13.8 / SC.L2-3.13.8

```powershell
Get-TlsCipherSuite | Select-Object -ExpandProperty Name | Sort-Object
```
*Attendu :* Aucune suite RC4/3DES/NULL ; suites ECDHE + AES-GCM en tête

### Signature et chiffrement SMB — exigence 3.13.8 / SC.L2-3.13.8

```powershell
Get-SmbServerConfiguration | Select RequireSecuritySignature,EncryptData,EnableSMB1Protocol ; Get-SmbClientConfiguration | Select RequireSecuritySignature
```
*Attendu :* RequireSecuritySignature = True ; EncryptData = True ; EnableSMB1Protocol = False

### Pare-feu — exigence 3.13.1 / SC.L2-3.13.1

```powershell
Get-NetFirewallProfile | Select Name,Enabled,DefaultInboundAction,LogBlocked
```
*Attendu :* Domain/Private/Public : Enabled = True, DefaultInboundAction = Block, LogBlocked = True

### LLMNR / mDNS / WPAD — exigence 3.13.1 / SC.L2-3.13.1

```powershell
Get-ItemProperty 'HKLM:\Software\Policies\Microsoft\Windows NT\DNSClient' | Select EnableMulticast,DoHPolicy
```
*Attendu :* EnableMulticast = 0 ; DoHPolicy = 2 si un serveur DoH est déclaré

### Rétention des journaux — exigence 3.3.1 / AU.L2-3.3.1

```powershell
Get-WinEvent -ListLog Security,System,Application | Select LogName,MaximumSizeInBytes
```
*Attendu :* Security >= 1 Go (2 Go avec -ExtendedLogRetention) ; export SIEM documenté séparément

### Sysmon (si installé) — exigence 3.14.6 / SI.L2-3.14.6

```powershell
Get-Service Sysmon64,Sysmon -ErrorAction SilentlyContinue ; Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 1
```
*Attendu :* Service en Running ; événements 1/3/11/22 présents

### Mode FIPS (si -EnableFIPSMode) — exigence 3.13.15 / SC.L2-3.13.15

```powershell
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy' | Select Enabled ; (Get-CimInstance Win32_OperatingSystem).LastBootUpTime ; (Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy').LastWriteTime
```
*Attendu :* Enabled = 1, puis redémarrage effectué (uptime postérieur à la modification). Rappeler la portée : FIPS couvre les modules Windows, pas les applications embarquant OpenSSL/Java. La conformité FIPS 140 du PRODUIT se prouve par le certificat de module, pas par cette clé

### Proxy machine (si -EnableForcedProxy) — exigence 3.13.1 / SC.L2-3.13.1

```powershell
Get-ItemProperty 'HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' | Select ProxySettingsPerUser,ProxyEnable,ProxyServer,ProxyOverride
```
*Attendu :* ProxySettingsPerUser = 0 ; ProxyEnable = 1 ; ProxyServer = hote:port SANS deuxième port ; ProxyOverride = <local> ; et, côté pare-feu, aucune sortie directe possible

### Isolation sortante (si -EnableStrictBastionRouting) — exigence 3.13.4 / SC.L2-3.13.4

```powershell
Get-NetFirewallProfile | Select Name,DefaultOutboundAction ; Get-NetFirewallRule | Where-Object { $_.Name -match "^MGFSO_EGRESS_" } | Select Name,Action,Protocol ; Test-NetConnection -ComputerName <bastion> -Port <port>
```
*Attendu :* DefaultOutboundAction = Block sur les 3 profils ; règles MGFSO_EGRESS_* : bastion, DNS 53 (UDP et TCP, avec adresse distante), DHCP, DC si joint ; bastion joignable AVANT et APRÈS application ; fichier RECOVERY_EGRESS.txt présent dans le dossier de sortie

### Protection DMA (constat EEI) — exigence 3.13.16 / SC.L2-3.13.16

```powershell
(Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard).AvailableSecurityProperties
```
*Attendu :* Contient 3 (protection DMA) ET 2 (Secure Boot). L absence du code 3 est un écart matériel à documenter, pas une conformité implicite

## Limites à énoncer explicitement

- Le mapping NIST 800-171 / CMMC est indicatif : il n a pas valeur de certification.
- Familles non adressées par un durcissement de poste : 3.2, 3.6, 3.7, 3.9, 3.10, 3.11, 3.12.
- LAPS, IPsec, Secure Boot et la protection DMA relèvent d une stratégie centralisée ou du firmware :
  le script les CONSTATE et documente l écart, il ne les configure pas.
- La rétention des journaux (3.3.1) se démontre par export SIEM, pas par la taille des fichiers .evtx.

