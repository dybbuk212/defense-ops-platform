# Wazuh

| Fichier | Rôle |
|---|---|
| `wazuh-agent-4.7.3-1.msi` | agent officiel (6 520 832 octets), non modifié |
| `ossec.conf.template` | configuration de l'agent (gabarit) |
| `custom-decoders/defense-meraglim.xml` | décodeur des résultats de conformité |
| `custom-decoders/defense-sysmon.xml` | décodeurs Sysmon complémentaires |

## Empreinte

```
d3a9f3a4a4705fa90860b388b9e358a341235ff8b911096094598b8c17209eeb  wazuh-agent-4.7.3-1.msi
```

## Installation

```powershell
$msi = '.\wazuh-agent-4.7.3-1.msi'
(Get-FileHash $msi -Algorithm SHA256).Hash.ToLower()   # doit correspondre
Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /qn WAZUH_MANAGER='10.0.0.10' WAZUH_REGISTRATION_SERVER='10.0.0.10'" -Wait
Copy-Item .\ossec.conf.template 'C:\Program Files (x86)\ossec-agent\ossec.conf' -Force
Restart-Service WazuhSvc
& 'C:\Program Files (x86)\ossec-agent\agent-auth.exe' -m 10.0.0.10
```

## Règles du manager (à ajouter côté serveur)

```xml
<group name="defense,">
  <rule id="100100" level="3">
    <decoded_as>defense-meraglim</decoded_as>
    <description>Audit de conformité exécuté</description>
  </rule>
  <rule id="100102" level="10">
    <if_sid>100100</if_sid>
    <field name="result">FAILED</field>
    <description>Contrôle de conformité en échec</description>
    <mitre><id>T1562</id></mitre>
  </rule>
</group>
```

Ces règles sont fournies à titre indicatif : elles n'ont pas été chargées sur
un manager réel dans cet environnement. Après ajout, validez avec
`wazuh-logtest` avant de recharger le manager.

## Version épinglée

L'agent est épinglé en 4.7.3 **volontairement** : le dépôt embarque le MSI pour
que le déploiement soit reproductible hors ligne. La mise à jour vers une
version ultérieure doit être testée avec `scripts/deploy/health-check.ps1`.
