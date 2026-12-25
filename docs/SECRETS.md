# Gestion des secrets

Ce document décrit **où vit chaque secret**, **comment il est injecté** et
**comment il est tourné**. Il remplace l'idée, fausse dans ce dépôt, d'un
« Vault pour tout » ou d'un « Workers Secrets pour tout ».

## 1. Règle de base : un secret appartient à l'exécution qui l'utilise

| Exécution | Secrets concernés | Mécanisme retenu | Pourquoi pas autre chose |
|---|---|---|---|
| Backend Node (`backend/`) | `DATABASE_URL`, `JWT_SECRET`, `AUDIT_HMAC_KEY`, `WAZUH_*`, `PFSENSE_*`, `AD_*`, `WINRM_*`, `CF_SERVICE_TOKEN`, `OTA_SIGNING_KEY_PEM` | variables d'environnement, fichier `.env` **non versionné**, ou `docker secret` / `systemd EnvironmentFile` en production | `wrangler secret` ne s'applique **pas** : le backend n'est pas un Worker Cloudflare |
| Workers (`cloudflare/workers/*`) | `CF_SERVICE_TOKEN`, `OTA_PUBLIC_KEY`, jetons d'accès | `wrangler secret put` → chiffrés par Cloudflare, exposés via `env` | un `.env` de Worker finit dans le bundle ou dans `[vars]` en clair |
| Postes Windows | clés d'agent Wazuh | déploiement par `install-all.ps1`, clé générée par le manager | jamais de clé partagée entre postes |
| CI GitHub Actions | `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID` | *Repository secrets* | jamais dans un workflow versionné |

**Conséquence directe :** un script qui fait `cd backend && wrangler secret put …`
échoue — `backend/` n'a pas de `wrangler.toml`. C'est l'un des défauts du patch
externe analysé dans [SECURITE-DEPENDANCES.md](SECURITE-DEPENDANCES.md).

## 2. Secrets du backend : trois options, du moins au plus robuste

1. **Développement** — `.env` local, ignoré par Git (`.gitignore`), généré ainsi :

   ```bash
   cp .env.example .env
   sed -i "s|change-me-32-chars-minimum-please-rotate|$(openssl rand -hex 32)|" .env
   sed -i "s|change-me-audit-chain-key|$(openssl rand -hex 32)|" .env
   ```

2. **Docker Compose** — `env_file` + secrets de fichiers montés :

   ```yaml
   services:
     api:
       env_file: [../.env]
       secrets: [audit_hmac_key]
   secrets:
     audit_hmac_key:
       file: ../keys/audit_hmac_key      # hors du dépôt, monté en lecture seule
   ```

3. **systemd** — `EnvironmentFile=/etc/defensecompliance/api.env` en `0600`,
   propriétaire du compte de service.

Dans les trois cas, `productionSafetyIssues()` refuse de démarrer si une valeur
`change-me` subsiste : le contrôle est exécuté, pas seulement documenté.

## 3. Ce que la clé `AUDIT_HMAC_KEY` a de particulier

Elle signe la chaîne d'audit. La tourner **invalide toutes les entrées
existantes** : `verify()` les déclarera altérées, à juste titre.

Procédure de rotation admise :

1. `POST /api/audit/chain/anchor` — fige l'état courant (enregistre le `head`).
2. Exporter le `head` et le nombre d'entrées dans le journal de changement.
3. Changer la clé, redémarrer.
4. Le premier `GET /api/audit/chain` renverra `valid:false` : c'est attendu et
   doit être **consigné** (rupture documentée), pas masqué.
5. Ne jamais « recalculer » l'ancienne chaîne avec la nouvelle clé : ce serait
   fabriquer une preuve.

## 4. Secrets des Workers

```bash
cd cloudflare/workers/ota-distributor
npx wrangler secret put OTA_PUBLIC_KEY      # saisie interactive, pas d'echo
npx wrangler secret list                     # vérifie les noms, jamais les valeurs
```

Deux pièges évités :

* **`echo "$SECRET" | wrangler secret put`** place la valeur dans l'historique du
  shell et dans les logs de la CI. Utiliser la saisie interactive ou un
  gestionnaire de secrets de CI.
* **Format de clé** : `ssh-keygen -t ed25519` produit une clé **OpenSSH**, que
  `crypto.subtle.importKey('spki' | 'pkcs8', …)` **n'accepte pas**. Le worker
  `ota-distributor` importe une clé au format SPKI/PKCS#8 dérivée d'un PEM :

  ```bash
  openssl genpkey -algorithm ED25519 -out keys/ota-signing.pem
  openssl pkey -in keys/ota-signing.pem -pubout -out keys/ota-signing.pub.pem
  npx wrangler secret put OTA_PUBLIC_KEY < keys/ota-signing.pub.pem
  ```

  Le backend signe avec `keys/ota-signing.pem` (jamais distribué), le worker
  vérifie avec la clé publique. La clé privée ne quitte pas le serveur.

## 5. Rotation

| Secret | Fréquence | Impact d'une rotation |
|---|---|---|
| `JWT_SECRET` | 90 j ou incident | toutes les sessions sont invalidées (comportement voulu) |
| `AUDIT_HMAC_KEY` | sur incident uniquement | rupture documentée de la chaîne (voir §3) |
| `CF_SERVICE_TOKEN` | 90 j | redéploiement des workers + variable backend |
| `PFSENSE_API_KEY` | 90 j | isolation indisponible jusqu'à mise à jour |
| `WAZUH_API_PASSWORD` | 90 j | inventaire agents indisponible jusqu'à mise à jour |
| clé OTA Ed25519 | 180 j | les paquets déjà distribués restent valides (ancienne clé publique) |

La rotation se planifie : elle n'est pas « automatique » ici, et aucun script du
dépôt ne prétend le contraire.

## 6. Ce qui n'est pas fait

* Pas de HashiCorp Vault : ajouter un serveur de secrets à maintenir n'a de sens
  qu'avec une équipe pour l'exploiter ; `docker secret` / `systemd` /
  `wrangler secret` couvrent le besoin à cette échelle.
* Pas de rotation automatisée (pas de cron, pas de job) : la procédure est
  manuelle et tracée.
* Aucun de ces chemins n'a été exécuté dans un environnement Cloudflare réel :
  les workers n'ont jamais été déployés (voir `CHANGELOG.md`).
