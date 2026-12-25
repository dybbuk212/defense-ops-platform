# Architecture

![Architecture](diagrams/architecture.png)

## 1. Principe directeur

Une seule règle structure tout le dépôt : **une donnée affichée doit avoir une
preuve derrière elle**. Concrètement :

| Donnée affichée | Origine réelle | Si l'origine est absente |
|---|---|---|
| score de conformité | `assessment_results` importés | `latestRun = null`, écran vide explicite |
| état d'un agent | cache Wazuh synchronisé | statut affiché + bandeau « manager injoignable » |
| trafic | API pfSense v2 / Suricata | `pfReachable: false` + message, jamais de zéros inventés |
| réponse de l'IA | worker Cloudflare, sinon règles locales | `provider: "local-rules"` visible dans l'UI |
| rapport | gabarits + base | mention « non disponible : <champ> » |

## 2. Composants

### Postes Windows (source de preuve)
* agent Wazuh 4.7.3 (MSI signé, empreinte vérifiée en CI) ;
* Sysmon haute fidélité (`scripts/sysmon/`) ;
* script `MeraglimFSO_v4.3-DEFENSE.ps1` (3089 lignes, `PARSE OK`) qui produit
  `state_before`, `evidence`, `summary`, `journal.jsonl`.

### Backend (`backend/`)
Node 20, Express 4, TypeScript strict, PostgreSQL 17. Dix modules :

| Module | Responsabilité | Écritures sensibles |
|---|---|---|
| `audit` | import, agrégats CMMC, POA&M, chaîne d'audit | PATCH POA&M |
| `ad` | inventaire LDAP, comptes inactifs | activation/désactivation |
| `agents` | inventaire Wazuh, redémarrages | restart agent |
| `deploy` | WinRM, 5 étapes, dry-run par défaut | apply = opt-in |
| `incidents` | cycle NIST 800-61, playbooks | transitions d'état |
| `ai` | assistant + garde-fous | aucune action infra |
| `traffic` | pfSense, Suricata, isolation | isolation réversible |
| `ota` | paquets signés Ed25519, vagues | publication |
| `dns` | overrides Unbound | push pfSense |
| `reports` | SSP / POA&M / synthèse (PDF, CSV, HTML, MD) | écriture disque |

Transversal : `middleware/` (JWT, RBAC + MFA, audit, rate limit, erreurs),
`services/` (clients Wazuh/pfSense/WinRM/LDAP, crypto, ordonnanceur),
`database/` (migrations + seeds).

### PostgreSQL
La chaîne d'audit est **append-only au niveau base** : un trigger refuse
`UPDATE`/`DELETE` sur `audit_log` (test d'intégration dédié). Chaque entrée
contient `prev_hash`, et le hash inclut `AUDIT_HMAC_KEY` si activé.

### Cloudflare (`cloudflare/`)
Trois workers, aucun n'a d'accès direct à la base :

| Worker | Rôle | Auth |
|---|---|---|
| `ai-gateway` | Workers AI, garde-fous, rate limit KV | jeton de service |
| `wazuh-proxy` | sous-ensemble lecture seule de l'API Wazuh | jeton de service + Access |
| `ota-distributor` | distribution signée depuis R2 | signature Ed25519 à chaque GET |

### Frontend (`frontend/`)
React 18 + Vite + Tailwind + TanStack Query + Recharts. Neuf modules d'écran.
Un mode démonstration (`VITE_DEMO=1`) sert des JSON réels capturés depuis l'API
et **refuse toute écriture** avec un message explicite.

## 3. Flux de données

![Flux de données](diagrams/data-flow.png)

## 4. Frontières de confiance

1. **Internet → backend** : rien n'est exposé directement ; nginx termine TLS,
   `/api` est proxifié, CSP `frame-ancestors 'none'`.
2. **Backend → équipements** : chaque client accepte `verifyTls=false` mais ce
   choix est explicite dans la configuration et journalisé.
3. **Backend → Cloudflare** : jeton de service révocable, jamais de clé
   Cloudflare côté serveur.
4. **LLM → infrastructure** : aucune arête. Le modèle reçoit des agrégats, ses
   sorties sont filtrées, et rien n'exécute sa réponse.

## 5. Défaillances connues (assumées)

| Mode de défaillance | Comportement actuel | Mitigation |
|---|---|---|
| PostgreSQL indisponible | `/api/health` → 503, UI « API dégradée » | sauvegarde + runbook restauration |
| `AUDIT_HMAC_KEY` changée | chaîne déclarée rompue au premier contrôle | consigné comme changement majeur |
| pfSense injoignable | synthèse trafic en repli local, `pfReachable: false` | runbook incident |
| Wazuh injoignable | inventaire issu du cache, bandeau d'obsolescence | resynchronisation manuelle |
| Worker IA en panne | repli moteur de règles, `provider` affiché | aucun blocage fonctionnel |
| Rollback d'isolation en échec | notification `critical` + procédure manuelle | `infra/pfsense/README.md` |
