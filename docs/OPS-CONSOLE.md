# Console d'exploitation (`/ops-console.html`)

Page statique servie par le frontend (`frontend/public/ops-console.html`),
ouverte à l'adresse `http://<hôte>/ops-console.html`. Elle lit **un seul**
endpoint : `GET /api/dashboard/summary`.

![Console d'exploitation](assets/ops-console.png)

## Ce qu'elle affiche

| Panneau | Source (aucun calcul d'interface) |
|---|---|
| Provenance (hôte, profil, mode, `runId`, version du script, fichier importé) | `assessments` |
| Conformité, PASS / WOULD_CHANGE / APPLIED / FAILED / SKIPPED | `assessments` + `assessment_results` |
| Familles CMMC 2.0 (6 familles, score par famille) | mapping `controls.cmmc` |
| Pratiques (110) : couvertes, avec réserve, non couvertes, non conclues + tableau par domaine | `practices` × `assessment_results` |
| Contrôles par phase (9 phases) | `controls.phase` |
| POA&M (ouverts, en cours, en retard, clos) et gravités | `poam_items` |
| Parc Wazuh (actifs, déconnectés, version obsolète, Sysmon absent) | `agents` |
| Chaîne d'audit (intégrité, nombre d'entrées, mode, tête) | `audit_log` |
| Incidents (statuts, gravités) | `incidents` |
| OTA (version, canal), DNS local, preuves hachées | `ota_packages`, `dns_overrides`, `evidence_files` |
| « Ce que ces chiffres ne disent pas » | texte renvoyé par l'API (`caveats`) |

Aucune série n'est générée côté navigateur : pas de `Math.random()`, pas de
compteur animé, pas d'incident inventé. Si une valeur manque, elle est à zéro et
la provenance est `null` — l'interface affiche « aucune exécution importée ».

## Authentification

La page appelle `POST /api/auth/login` (mot de passe + TOTP si le compte l'a
activé). Le jeton d'accès est conservé en `sessionStorage` pour la durée de
l'onglet, jamais dans un cookie posé par la page, et envoyé en
`Authorization: Bearer`. Le bouton *Quitter* appelle `POST /api/auth/logout`
(révocation du jeton de rafraîchissement).

## Mode hors ligne

Le fichier embarque un **instantané figé** de la dernière réponse réelle utilisée
pour la capture ci-dessus (exécution `3125cf39`, importée le 2026-12-25). Il ne
sert que si l'API est injoignable, et la page l'annonce alors en haut :
« Aperçu hors ligne : les valeurs affichées sont un instantané figé ». C'est le
cas dans un aperçu de fichier sans réseau. Ce n'est **pas** de la télémétrie
temps réel, et ce n'est pas un jeu de démonstration : ce sont les valeurs réelles
d'une exécution passée.

## Budget et rafraîchissement

Rafraîchissement toutes les 30 s, dans le budget du routeur `dashboard`
(120 requêtes/min, voir `docs/CODE-SCANNING.md` § 3).

## Historique

La page Zabbix fournie dans la revue affichait des métriques qui n'existent pas
dans ce produit (températures, ventilateurs, coût LLM au compteur) et des
incidents inventés (`INC-001…`), un score « 87,2 % » et un donut de 110 pratiques
sans source. Ces éléments ont été retirés : les panneaux ci-dessus remplacent la
télémétrie NAS par les seules données que le système importe et signe.
