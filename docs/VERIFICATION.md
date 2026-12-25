# Journal de vérification

Tout ce qui suit a été **exécuté** dans l'environnement de construction le
2026-12-25 (Node 20.20.2, PostgreSQL 17.12, PowerShell 7.4.6, Linux x86-64).
Les commandes sont reproductibles telles quelles.

---

## 1. Chaîne de compilation et de tests

| # | Commande | Résultat |
|---|---|---|
| 1 | `cd backend && tsc --noEmit` | **0 erreur** |
| 2 | `cd backend && npm test` | **19 pass / 0 fail** (1,3 s) |
| 3 | `cd backend && npm run test:integration` | **7 pass / 0 fail** (2,7 s) |
| 4 | `cd frontend && tsc --noEmit` | **0 erreur** |
| 5 | `cd frontend && VITE_DEMO=1 vite build` | **succès** — 635,07 kB JS (185,41 kB gzip), 17,80 kB CSS |
| 6 | `tsc --noEmit` dans les 3 workers | **0 erreur** ×3 |
| 7 | `node tools/verify-configs.mjs` | JSON 39 valides · XML 5 équilibrés · YAML 6 · 2 binaires conformes |
| 8 | `pwsh /tmp/parse.ps1` sur `scripts/` | **4 fichiers PARSE OK** (install-all 686 j., uninstall 436 j., health-check 448 j., MeraglimFSO 22 253 j.) |

### Note sur le test #2

Le test « verify() » a d'abord échoué **quand `DATABASE_URL` était défini**
(18/19) : il supposait qu'aucune base n'était joignable. Le test a été rendu
hermétique (il accepte les deux environnements et vérifie le contrat dans
chacun). Il s'agit d'un défaut de test, pas du code applicatif — consigné ici
plutôt que corrigé en silence.

---

## 2. Base de données réelle (PostgreSQL 17.12)

| Vérification | Valeur |
|---|---|
| tables créées | 24 + `schema_migrations` |
| pratiques CMMC | 110 |
| contrôles rattachés | 44 |
| résultats d'évaluation | 44 |
| POA&M | 34 |
| agents | 3 |
| utilisateurs | 1 (admin avec MFA) |

---

## 3. Parcours API de bout en bout (18 étapes, `200/201` attendus)

Extrait de la sortie réelle :

```
1. login MFA             → 200 role=admin mfa=True
2. POA&M update          → 200 status=InProgress pct=40
3. incident créé         → 201 id=INC-2026-0002
4. transition interdite  → 409 open → closed
5. transition autorisée  → 200 status=investigating phase=detection
6. playbook dry-run      → 200 étapes=5
7. isolation dry-run     → 201 token=rb_… rollback à +10 min
8. justification courte  → 422 validation échouée
9. apply bloqué          → 409 DRY_RUN_LOCKED
10. déploiement dry-run  → 201 statut=success étapes=5
11. rapports             → 12 fichiers (ssp/executive/poam × pdf/csv/html/md),
                           1 081 à 12 234 octets
12. OTA publish          → 201 signature Ed25519 + sha256
13. OTA plan             → 201 vagues canary/pilot/broad
14. DNS push pfSense     → 201 « push désactivé » (pas de fausse confirmation)
15. DNS local            → 201 wazuh2.corp.local → 10.0.0.11
16. chaîne d'audit       → 200 valide=True entrées=66 mode=hmac-sha256
17. IA (repli local)     → 200 provider=local-rules
18. garde-fou IA         → 200 bloqué=True règle=prompt-injection
```

Points d'honnêteté observés :

* l'étape 8 prouve que la validation refuse une justification trop courte
  (422) — pas un succès déguisé ;
* l'étape 9 prouve que l'action potentiellement destructive est bloquée en
  configuration par défaut ;
* l'étape 14 prouve que le module DNS **n'affirme pas** avoir poussé une règle
  quand pfSense n'est pas configuré ;
* l'étape 17 prouve que la panne du worker IA ne casse pas le service.

---

## 4. Frontend

| Élément | Valeur |
|---|---|
| modules d'écran | 9 |
| captures générées | 6 (`docs/screenshots/`) via Playwright |
| erreurs console | 0 |
| source des données des captures | fixtures extraites de l'API réelle (`frontend/public/demo/*.json`) |

---

## 5. Ce que ce journal ne prouve pas

* Aucun appel réel à Wazuh, pfSense, Active Directory ou WinRM n'a eu lieu :
  les clients renvoient des erreurs de connexion gérées, pas des données.
* `docker compose up`, `terraform apply`, `wrangler deploy` : **non exécutés**.
* Aucune installation sur poste Windows : le parse PowerShell et les empreintes
  binaires sont vérifiés, pas l'exécution.
* Les 34 POA&M et le score de 15 % proviennent du dossier `examples/derived/`,
  qui est une exécution réelle du script en mode Audit sur un poste de
  laboratoire — pas d'un environnement de production.
