# Sécurité de la plateforme

Ce document décrit le modèle de menace de **l'outil de supervision**, pas du poste
durci. Durcir les endpoints avec un outil non durci serait une faute de conception.

## 1. Actifs à protéger

| Actif | Sensibilité | Où |
|---|---|---|
| Preuves de configuration des postes | Moyenne — révèle la topologie et les faiblesses | `data/seed/raw/`, `data/derived/` |
| Journal d'audit | Élevée — opposable en audit | `data/audit/audit-log.jsonl` |
| Plan de déploiement généré | Élevée — contient les adresses du bastion et du DC | réponse de `/api/plan`, journal |
| Identité de l'opérateur | Moyenne | en-tête `x-actor` du reverse proxy |

**Aucun secret n'est stocké par cette version** : pas de mot de passe de poste, pas de
clé d'API SIEM, pas de jeton. Si un jour un exécuteur distant est ajouté, les
identifiants devront venir d'un coffre (Vault, KMS) et jamais d'un fichier `.env` commité.

## 2. Surface d'attaque

| Surface | Exposée ? | Mitigation en place |
|---|---|---|
| `POST /api/plan` | oui | validation stricte des entrées, refus des incohérences, aucune exécution |
| `POST /api/notes` | oui | longueur limitée (2000), journalisé |
| Lecture `/artifacts/*` | oui | confinement au dossier `data/seed/raw` (vérification de préfixe), `nosniff` |
| Écriture de fichiers | non | aucun endpoint n'écrit hors du journal d'audit |
| Exécution de commandes | non | **aucun** `child_process` dans le code du serveur |
| Dépendances tierces | non | zéro paquet npm |

Notes :
- Le serveur répond `Content-Security-Policy: default-src 'none'` sur les réponses JSON et
  sert une interface sans ressource externe (pas de CDN, pas de police distante).
- Aucune donnée utilisateur n'est rendue sans échappement : `esc()` couvre
  `& < > " '` dans `web/app.js`.
- `readBody` plafonne le corps à 256 Ko.

## 3. Ce qui protège réellement en production

1. **Reverse proxy authentifiant** devant le service (Cloudflare Access, IIS + Windows
   Auth, Apache + Kerberos). L'outil ne fait pas d'authentification.
2. **Réseau d'administration** : jamais d'exposition sur Internet, jamais sur le VLAN des
   utilisateurs.
3. **Journalisation hors bande** : le `head` de la chaîne d'audit doit être copié
   périodiquement vers un support non réinscriptible.
4. **Séparation des rôles** : celui qui lance `-Mode Apply` n'est pas celui qui valide le
   POA&M.

## 4. Limites honnêtes du journal d'audit

La chaîne SHA-256 détecte :
- la modification d'une entrée ;
- la suppression d'une entrée intermédiaire ;
- la réordonnancement de deux entrées.

Elle **ne détecte pas** :
- la réécriture complète de la chaîne par un administrateur qui recalcule tous les
  hachages depuis `GENESIS` ;
- la troncature de la fin du fichier (les dernières entrées peuvent disparaître sans
  rupture apparente).

C'est pourquoi `/api/audit/verify` affiche le `head` courant : **c'est cette valeur qu'il
faut externaliser**. Sans externalisation, la chaîne prouve la cohérence du fichier, pas
sa complétude. Le test `journal d audit : chaîne valide puis altération détectée` vérifie
la détection sur un fichier altéré.

## 5. Avant une mise en production réelle

| À faire | Pourquoi |
|---|---|
| Remplacer le fichier JSONL par une base avec rôles et sauvegarde | Volume, concurrence, restauration |
| Ajouter une authentification et du RBAC (lecteur / opérateur / auditeur) | L'outil n'en a aucune |
| Signer les plans générés (HMAC) et les archiver | Un plan exécuté doit être retrouvable et non répudiable |
| Externaliser le `head` de chaîne (horodatage qualifié, S3 Object Lock) | Complétude, pas seulement cohérence |
| Restreindre `/artifacts/` aux profils « auditeur » | Les preuves brutes révèlent la faiblesse du parc |
| Tester la restauration (pas seulement la sauvegarde) | Une preuve non restaurable n'est pas une preuve |

## 6. Signaler une vulnérabilité

Créer un ticket privé (Security Advisory GitHub) plutôt qu'une issue publique. Indiquer :
version, chemin, étapes de reproduction, impact. Ne pas joindre de données réelles de
production : les preuves de ce dépôt suffisent pour reproduire.
