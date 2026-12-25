# Runbook — reprise après sinistre

## 1. Objectifs

| Indicateur | Cible | Base de calcul |
|---|---|---|
| RTO (perte de service admissible) | 4 h | redéploiement Docker + restauration dump |
| RPO (perte de données admissible) | 24 h | sauvegarde quotidienne |
| Intégrité de la chaîne | 100 % | vérifiée avant toute reprise de service |

## 2. Scénarios

### A. Perte du serveur applicatif (base intacte)

1. Reconstruire l'hôte, installer Docker.
2. `docker compose up -d` avec le même `.env` (**même `AUDIT_HMAC_KEY`**).
3. `/api/health` doit renvoyer `ok` : la chaîne est vérifiée automatiquement
   au démarrage ; si `auditChain.valid=false`, **ne pas** générer de rapports.

### B. Perte de la base

1. Restaurer le dernier dump (`RUNBOOKS/backup-restore.md`).
2. Comparer le `head` de chaîne au dernier `head` connu (noter les ancres
   `POST /api/audit/chain/anchor` dans le journal des changements).
3. Reprendre le service ; reconcilier la fenêtre RPO perdue avec les artefacts
   `out/` des postes (réimporter : `POST /api/audit/import`).

### C. Compromission du serveur

1. **Isoler** l'hôte (règles pare-feu), ne pas l'éteindre avant capture.
2. Capturer : `pg_dump`, `/var/log`, `REPORTS_DIR`, processus, connexions.
3. Considérer tous les jetons comme compromis :
   * rotation `JWT_SECRET` (invalide toutes les sessions) ;
   * rotation `AUDIT_HMAC_KEY` → **la chaîne existante devient invérifiable** :
     archiver son `head` avant rotation, l'annoncer comme rupture documentée ;
   * rotation `CF_SERVICE_TOKEN` et clé d'API pfSense ;
   * réenrôlement des agents Wazuh.
4. Reconstruire depuis une image propre, restaurer une sauvegarde antérieure
   à la compromission, puis rejouer les preuves.

### D. Perte de la clé de signature OTA

1. Générer un nouveau couple, mettre à jour `OTA_PUBLIC_KEY` du worker.
2. Republi­er les paquets avec la nouvelle signature.
3. Les paquets déjà distribués restent valides côté poste (ils étaient signés
   par l'ancienne clé) : documenter la date de bascule.

## 3. Ordre de reprise

```
1. PostgreSQL restauré et vérifié
2. API démarrée, /api/health = ok, chaîne valid = true
3. Frontend redéployé
4. Workers Cloudflare (secrets vérifiés via /health)
5. pfSense / Wazuh reconnectés
6. Agents synchronisés (POST /api/agents/sync)
7. Rapports régénérés et diffusés
```

Ne pas inverser 1 et 2 : démarrer l'API sur une base vide crée une nouvelle
chaîne, et vous perdez la continuité de preuve.

## 4. Communication

| Destinataire | Quand | Message type |
|---|---|---|
| RSSI | immédiat | nature de l'incident, RTO estimé, intégrité de la chaîne |
| Direction | à H+1 | impact contractuel (CMMC), plan de reprise |
| Clients | si données concernées | obligation contractuelle, pas d'improvisation |
| C3PAO | si audit en cours | suspension officielle, reprise documentée |

## 5. Exercice

Un exercice annuel est nécessaire pour satisfaire IR.L2-3.6.3. **Aucun exercice
n'a été réalisé dans cet environnement** : le runbook décrit la procédure, il
ne constitue pas une preuve de test.
