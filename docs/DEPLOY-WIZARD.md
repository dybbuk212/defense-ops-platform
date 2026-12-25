# Assistant de déploiement — MeraglimFSO v4.3-DEFENSE

Page `/deploy` de l'interface, adossée à deux endpoints :

| Endpoint | Rôle | Écrit sur le poste ? |
|---|---|---|
| `POST /api/deploy/plan` | construit la **ligne de commande exacte** et la vérifie contre le bloc `param()` du script | non |
| `POST /api/deploy/execute` | déroule les étapes du profil via le client WinRM | seulement si `DEPLOY_DRY_RUN=false` **et** `mode=apply` |

![Plan exécutable puis résultats dry-run réels](screenshots/deploy-result.png)

![Plan refusé : proxy activé sans adresse](screenshots/deploy-plan.png)

## Le principe : le script fait foi

`backend/src/modules/deploy/deploy-plan.service.ts` lit le bloc `param()` de
`scripts/meraglim/MeraglimFSO_v4.3-DEFENSE.ps1` (noms, types, `ValidateSet`,
alias) et vérifie **chaque drapeau émis** avant de rendre le plan. Trois
conséquences concrètes :

1. un paramètre inexistant est refusé **ici**, avec son nom, au lieu d'échouer
   sur le poste (`A parameter cannot be found that matches parameter name`) ;
2. les `ValidateSet` sont respectés (profils, `SysmonMode`, `AsrMode`…) ;
3. `backend/tests/unit/deploy-plan.test.ts` vérifie aussi que **le guide du
   script** ne documente que des paramètres réels — la dérive documentaire est
   détectée au même titre que la dérive de code.

## Ce que le plan refuse, et pourquoi

| Blocage | Condition |
|---|---|
| `PROFILE_UNKNOWN` | profil hors du `ValidateSet` du script |
| `PROFILE_NOT_ORCHESTRATED` | profil accepté par le script mais sans séquence d'étapes côté API (aujourd'hui : `DefenseHighSecurity`, `DefenseAirGapped`, `DefenseKiosk`) |
| `PROXY_SERVER_INVALID` / `PROXY_PORT_INVALID` | `-EnableForcedProxy` sans adresse valide, ou port hors 1-65535 |
| `BASTION_IP_INVALID` / `BASTION_PORT_INVALID` | `-EnableStrictBastionRouting` sans IPv4 de bastion |
| `FLAG_UNKNOWN` | drapeau absent du bloc `param()` (garde-fou ultime) |
| `UNSAFE_VALUE` | valeur contenant `' " ` $ ; | & < > \` ou un saut de ligne → refus, jamais d'échappement |

Les valeurs passent par `quotePs()` : on **refuse** au lieu d'échapper. Une
adresse de proxy contenant `'; Remove-Item …` ne produit pas un plan exécutable.

## Ce que l'interface ne fait pas

* **Aucun journal fabriqué.** La première version proposée simulait une sortie
  avec `setInterval` et des lignes `[OK] Audit completed. 42 controls compliant`
  alors que rien n'était exécuté. Ici, la section « Résultats réels » affiche ce
  que `POST /api/deploy/execute` a réellement renvoyé, étape par étape.
* **Aucun indicateur inventé.** Les tuiles « 12/65 endpoints en FIPS »,
  « 8/65 derrière le proxy » n'ont pas de source : la base ne contient pas ces
  informations par poste. Elles ne sont pas affichées.
* **Aucun identifiant dans le plan.** Les identifiants WinRM restent côté serveur
  (`WINRM_USER` / `WINRM_PASSWORD`) et ne sont jamais interpolés dans la ligne
  de commande du script, qui n'en a pas besoin.

## Prérequis de bon fonctionnement

`CORS_ORIGINS` doit contenir l'URL **exacte** depuis laquelle l'interface est
ouverte (`http://localhost:5173` en développement). Une origine absente des
mécanismes est refusée en `403 CSRF_ORIGIN` sur toute méthode mutante ; le
serveur journalise l'origine refusée une fois, et le message le dit désormais.

## Limites assumées

* Le client WinRM (`backend/src/services/winrm.client.ts`) n'a **jamais** été
  exécuté contre un hôte Windows réel depuis cet environnement : pas de domaine,
  pas de port 5986 joignable. `DEPLOY_DRY_RUN=true` par défaut, et le mode
  `apply` est refusé tant que cette variable n'est pas explicitement passée à
  `false` (`409 DRY_RUN_LOCKED`).
* Les étapes 2 à 5 du profil `DefenseStandard` (installeur Wazuh, Sysmon,
  enrôlement) n'ont été vérifiées qu'en dry-run.
* `-Force` n'est **pas** un garde-fou de `Apply` dans le script v4.3 : il ne sert
  qu'à passer outre le refus Defender en présence d'un antivirus tiers et le
  refus d'isolation quand le bastion ne répond pas. Le guide du script a été
  corrigé sur ce point, et l'interface le rappelle sous le sélecteur de mode.
