# Runbook — réponse à incident

![Flux](../diagrams/incident-flow.png)

## 0. Déclencheurs

| Source | Exemple | Sévérité initiale |
|---|---|---|
| Wazuh règle 92650 | accès LSASS suspect | high |
| Suricata 9000005 | balise C2 connue | critical |
| Wazuh règle 5710 | 40+ échecs auth en 10 min | medium |
| Signalement utilisateur | hameçonnage | medium |

## 1. Qualifier (≤ 15 min)

```bash
TOKEN=…   # jeton opérateur avec MFA
curl -s -X POST localhost:4000/api/incidents -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"title":"Accès LSASS suspect sur POSTE-12","severity":"high","host":"POSTE-12","mitre":["T1003.001"],"playbookId":"ransomware"}' | jq
```

Le SLA est calculé automatiquement selon la sévérité (4 h critical → 72 h low).

## 2. Confiner (opt-in, réversible)

⚠️ **Toujours commencer par un dry-run.** Vérifiez la sortie : elle liste
exactement l'alias et la règle qui seraient créés.

```bash
# Simulation
curl -s -X POST localhost:4000/api/traffic/isolate -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"ip":"10.0.10.21","dryRun":true,"seconds":900,"justification":"Règle 92650 : accès LSASS suspect, confinement demandé par le SOC"}' | jq

# Réel (même requête, dryRun:false) — MFA obligatoire
```

**Annulation immédiate :**

```bash
curl -s -X POST localhost:4000/api/traffic/isolate/undo -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' -d '{"tokenId":"rb_xxxxx_yyyyyy"}' | jq
```

Le rollback automatique se déclenche à l'échéance (job `traffic.expire-isolations`,
toutes les 60 s). Si le rollback échoue, une notification `critical` est émise :
appliquez alors la procédure manuelle de `infra/pfsense/README.md`.

## 3. Capturer les preuves AVANT toute extinction

```powershell
# Sur le poste (procédure manuelle, tracée dans le journal de l'incident)
wevtutil epl Microsoft-Windows-Sysmon/Operational C:\Evidence\sysmon.evtx
wevtutil epl Security C:\Evidence\security.evtx
Get-FileHash C:\Evidence\*.evtx -Algorithm SHA256 | Export-Csv C:\Evidence\hashes.csv
```

Consigner le hash dans l'incident :

```bash
curl -s -X POST localhost:4000/api/incidents/INC-2026-0001/events \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"kind":"evidence","body":"sysmon.evtx sha256=… (export 04:32Z)"}' | jq
```

## 4. Éradiquer

* réimage depuis la golden image (`POST /api/deploy/execute`, mode `dry-run` d'abord) ;
* blocage des IOC au pare-feu / DNS ;
* rotation des identifiants exposés (compte de service, jeton d'API).

## 5. Rétablir et prouver

```bash
curl -s -X POST localhost:4000/api/audit/import -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' -d '{"dir":"./examples/derived"}' | jq
curl -s localhost:4000/api/audit/chain -H "authorization: Bearer $TOKEN" | jq '{valid,count}'
```

Comparer le nouveau score à celui d'avant l'incident : une régression signale
un poste non remis en état.

## 6. Clôturer

```bash
# transitions autorisées uniquement : investigating → contained → eradicated → recovered → closed
curl -s -X POST localhost:4000/api/incidents/INC-2026-0001/transition \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"to":"contained","note":"poste isolé 04:28Z, rollback à 04:43Z"}' | jq
```

La clôture sans passage par `recovered` renvoie **409** : c'est volontaire.

## 7. Leçons apprises

Ajouter un événement `note` avec : cause racine, action corrective, contrôle
CMMC concerné, et lien vers le POA&M créé. Sans POA&M, la leçon n'est pas suivie.
