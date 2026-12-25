# Sysmon

| Fichier | Usage |
|---|---|
| `sysmon64.exe` | binaire officiel Sysinternals (v15.x), **non modifié** |
| `Eula.txt` | licence Microsoft, obligatoire pour la redistribution |
| `sysmon-config-minimal.xml` | profil faible bruit (postes, serveurs peu sollicités) |
| `sysmon-config-highfidelity.xml` | profil complet (~40–80 Mo/jour/poste) |

## Empreinte

```
b77c0b98fc1badcc362d2a11df45f55361d54dc1b73b38e77d29a9bf1dea9b5a  sysmon64.exe
```

Vérification côté Windows (obligatoire avant installation) :

```powershell
$exe = '.\sysmon64.exe'
(Get-FileHash $exe -Algorithm SHA256).Hash.ToLower() -eq 'b77c0b98...'
(Get-AuthenticodeSignature $exe).Status   # doit renvoyer 'Valid'
```

La signature Authenticode ne peut **pas** être vérifiée sous Linux : c'est
pourquoi la CI compare l'empreinte SHA-256 et que la vérification de signature
est déléguée aux scripts PowerShell exécutés sur Windows.

## Installation

```powershell
.\sysmon64.exe -accepteula -i .\sysmon-config-highfidelity.xml
.\sysmon64.exe -c .\sysmon-config-minimal.xml   # changement de profil à chaud
Get-Service Sysmon64
```

## Désinstallation

```powershell
.\sysmon64.exe -u
```

Attention : la désinstallation supprime les journaux Sysmon encore présents
dans le canal `Microsoft-Windows-Sysmon/Operational`. Exportez-les avant si
vous devez les conserver (AU.L2-3.3.8).
