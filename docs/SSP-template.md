# Modèle de SSP (System Security Plan) — squelette relié aux contrôles réellement outillés

> Ce modèle ne remplace pas le SSP exigé par le CMMC. Il fournit, pour chaque pratique
> couverte techniquement, **la preuve exacte** qu'un auditeur peut rejouer. Les pratiques
> non couvertes sont listées explicitement, avec la mention « hors outillage script ».

## 1. Identification du système

| Champ | Valeur |
|---|---|
| Nom du système | |
| Propriétaire / mission | |
| Boundary (postes, serveurs, réseaux, données CUI) | |
| Environnement (interne / cloud / hybride) | |
| ISSO nommé le | |
| Date de la dernière revue | |

## 2. Boundary et flux CUI

Décrire : où la CUI est stockée, traitée, transmise ; quels postes entrent dans le
boundary ; où sont les points de sortie (proxy, bastion) ; quels systèmes sont hors
boundary et pourquoi.

## 3. Pratiques couvertes par le durcissement de poste

Format à reproduire pour chaque pratique de la matrice dont le statut est
`Couvert — conforme` ou `Couvert — écart constaté` :

| Champ | Exemple |
|---|---|
| Pratique | SC.L2-3.13.11 |
| Exigence 800-171 | 3.13.11 |
| Contrôle outillé | `BitLocker_XTS256_Policy`, `BitLocker_OSVolume` |
| Commande de vérification | `manage-bde -status C:` |
| Résultat attendu | `Fully Encrypted`, `XTS-AES 256`, protecteurs TPM + Recovery Password |
| Preuve archivée | `evidence-<run>.json`, `summary-<run>.csv` |
| Responsable | |
| Fréquence de contrôle | |

Les 20 vérifications prêtes à rejouer sont produites par le script dans
`CHECKLIST_AUDITEUR.md` (inclus dans le dossier de preuves et consultable dans
l'interface, onglet « Preuves »).

## 4. Pratiques non couvertes — à traiter hors script

| Famille | Pratiques | Traitement attendu |
|---|---|---|
| 3.2 (AT) | 3 | formation et sensibilisation |
| 3.6 (IR) | 3 | plan de réponse, tests d'exercice |
| 3.7 (MA) | 6 | maintenance, journaux d'intervention |
| 3.9 (PS) | 2 | filtrage du personnel, transferts |
| 3.10 (PE) | 6 | contrôle physique des locaux |
| 3.11 (RA) | 3 | analyse de risque, scans de vulnérabilités |
| 3.12 (CA) | 4 | évaluation, plan d'action, audits internes |

Les 55 pratiques techniques « non outillées par ce script » figurent dans
`data/derived/poam.json` (`notTooled`) : chacune devra être couverte par une GPO, un MDM,
une appliance ou une procédure documentée.

## 5. Annexe : inventaire des preuves

| Run | Date | Version du script | Profil | Couverture | Emplacement |
|---|---|---|---|---|---|
| | | 4.3.0-DEFENSE | DefenseStandard | 17,1 % (6/40) | `data/seed/raw/` |
