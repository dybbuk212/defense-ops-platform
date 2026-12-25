# Architecture

## 1. Vue d'ensemble

```
  Poste Windows                                Serveur d'administration
 ┌───────────────────────────┐               ┌──────────────────────────────────┐
 │ MeraglimFSO_v4.3-DEFENSE  │   dossier     │ tools/import-artifacts.mjs       │
 │  -Mode Audit              │──────────────▶│   evidence-*.json                │
 │  -GenerateProofPackage    │  de preuves   │   summary-*.csv                  │
 │  -FullCmmcMapping         │               │   cmmc-practices-*.csv (110)     │
 └───────────────────────────┘               │            │                     │
                                             │            ▼                     │
                                             │   data/derived/*.json            │
                                             │            │                     │
                                             │            ▼                     │
                                             │  server/server.mjs  ◀── web/ (SPA)│
                                             │   ├─ /api/overview               │
                                             │   ├─ /api/practices (110)        │
                                             │   ├─ /api/plan  → plan.mjs       │
                                             │   └─ /api/audit → audit.mjs      │
                                             │            │                     │
                                             │            ▼                     │
                                             │   data/audit/audit-log.jsonl     │
                                             │   (chaîne SHA-256, append-only)   │
                                             └──────────────────────────────────┘
```

Le flux est **unidirectionnel** : le script produit des preuves, l'importateur les
normalise, l'interface les lit. Aucune commande ne repart vers le poste depuis l'API.

## 2. Décisions d'architecture

### 2.1 Zéro dépendance externe

Le serveur n'utilise que la bibliothèque standard de Node (`node:http`, `node:crypto`,
`node:fs`). Raison : cet outil tourne sur un réseau d'administration durci, souvent sans
accès à un registre npm. Chaque paquet ajouté serait une surface d'attaque et une dette
de mise à jour sur un poste qui, par ailleurs, interdit les exécutables non approuvés.
Conséquence assumée : pas de framework, pas d'ORM, pas de bibliothèque de graphiques —
les SVG sont générés à la main, et la persistance est un fichier JSONL.

### 2.2 Un fichier de preuve, une seule source de vérité

`data/derived/` est **entièrement régénérable** depuis `data/seed/raw/` par
`tools/import-artifacts.mjs`. Rien n'y est saisi à la main : les compteurs, les statuts
et le POA&M sont dérivés des fichiers produits par le script. Le dépôt peut donc être
rejoué et comparé (diff) — un chiffre qui change sans nouvelle exécution est visible.

### 2.3 Séparation stricte entre « mesuré » et « souhaité »

| Nature | Où | Exemple |
|---|---|---|
| Constat mesuré | `data/derived/overview.json` | 6 PASS / 34 WOULD_CHANGE / 4 hors profil |
| Intention de déploiement | `POST /api/plan` (jamais persisté comme un état) | « voici les commandes à lancer » |
| Trace d'action | `data/audit/audit-log.jsonl` | « un opérateur a demandé un plan le … » |

L'interface n'affiche **jamais** un contrôle comme « appliqué » si le script ne l'a pas
mesuré `APPLIED`. Le mode Audit produit `WOULD_CHANGE`, et le libellé le dit.

### 2.4 Le planificateur comme garde-fou, pas comme télécommande

`server/plan.mjs` est une fonction pure : entrée = paramètres d'un poste, sortie = plan.
Elle encode des règles de sécurité, pas des préférences :

1. pas d'`Apply` sans `Audit` importé pour ce poste (sinon pas d'état initial comparable) ;
2. `wazuhManagerIp ≠ bastionIp` ⇒ refus (l'isolation sortante couperait l'agent) ;
3. FIPS sur poste joint ⇒ avertissement Kerberos/RC4 ;
4. `-Force` jamais implicite, toujours assorti de l'avertissement ;
5. toujours une étape `-WhatIf`, un `-Mode Rollback`, et la procédure hors bande.

Ces règles sont couvertes par des tests (`server/tests.mjs`), y compris le cas de refus.

## 3. Où placer l'authentification

Le service écoute sur un réseau d'administration. Il ne fait **aucune** authentification
lui-même : il *doit* être placé derrière un composant qui la porte.

| Déploiement | Composant d'authentification | En-tête à propager |
|---|---|---|
| Cloudflare | Access (Zero Trust), policy par groupe + MFA | `Cf-Access-Jwt-Assertion` (à vérifier côté reverse proxy, pas seulement à sa présence) |
| Interne AD | IIS/ARR + Windows Authentication, ou Apache + `mod_auth_kerb` | `X-Remote-User` |
| Laboratoire | `ssh -L 8080:127.0.0.1:8080` | aucun (loopback only) |

Le serveur journalise l'en-tête `x-actor` fourni par le proxy : c'est **une déclaration**,
pas une preuve d'identité. Sans proxy devant, l'acteur vaut `anonymous` et l'audit reste
honnête à ce sujet.

## 4. Performance et volumétrie

| Grandeur | Ordre de grandeur | Remarque |
|---|---|---|
| Contrôles par run | 44 | fichier JSON de ~20 Ko |
| Pratiques CMMC | 110 | fichier de ~25 Ko |
| Runs historisés | illimité (1 entrée par run) | `runs.json` |
| Journal d'audit | 1 ligne par action | relecture intégrale à chaque vérification : au-delà de ~100 000 entrées, passer en SQLite ou en base |

Choix de lecture simple (fichiers chargés à la demande) : pour un parc de quelques
dizaines de postes, c'est suffisant et auditable. Au-delà, la base devient nécessaire —
mais ce n'est pas la même décision de sécurité (voir `SECURITY.md`, §5).
