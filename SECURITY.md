# Politique de sécurité

## 1. Signaler une vulnérabilité

Contact : `security@defensecompliance.local` (adresse de démonstration — à
remplacer par votre canal réel avant publication).

Merci d'inclure : version, chemin de reproduction, impact, et si possible un
test qui échoue. **Ne pas ouvrir d'issue publique.**

Délais cibles : accusé de réception sous 72 h, première analyse sous 7 jours.

## 2. Posture du dépôt

| Domaine | Mesure en place | Vérifié par |
|---|---|---|
| secrets | aucun secret versionné, `.gitignore` strict | `security-scan.yml` |
| dépendances | `npm audit` : 0 avis sur l'arbre unique (workspaces : backend, frontend, 3 workers) ; gate CI + Dependabot (`.github/dependabot.yml`) | `security-scan.yml`, `docs/SECURITE-DEPENDANCES.md` |
| binaires tiers | empreintes SHA-256 épinglées | `tools/verify-configs.mjs` |
| chaîne d'audit | HMAC-SHA256 + `prev_hash`, append-only en base | test d'intégration |
| authentification | JWT court + refresh haché, MFA TOTP pour les actions sensibles | test d'intégration |
| actions destructives | dry-run par défaut, bornées, réversibles, MFA | tests + revue |
| IA | garde-fous entrée/sortie, aucune exécution d'action | tests unitaires |
| OTA | signature Ed25519 revérifiée à chaque téléchargement | code du worker |
| en-têtes HTTP | helmet + CSP restrictive + nginx | manuel |
| CSRF | pas de cookie de session pour l'authentification (JWT `Bearer`) ; refresh `SameSite=Strict` ; `Origin` vérifié sur les méthodes mutantes → 403 `CSRF_ORIGIN` | `tests/unit/guards.test.ts`, test d'intégration |
| limitation de débit | limiteur global 600/min + budget par routeur (30 à 120/min), compteurs cloisonnés | `docs/CODE-SCANNING.md` §3 |
| analyse statique | CodeQL `security-extended`, une exclusion motivée (CSRF), motif versionné | `.github/codeql/codeql-config.yml` |

## 3. Limites connues (à connaître avant déploiement)

1. **`ldapjs@2` est décommissionné en amont.** Le dépôt l'utilise pour
   l'intégration AD (API stable) ; une migration vers un client maintenu est
   un chantier identifié.
2. **`bcryptjs`** est utilisé au lieu de `bcrypt` natif pour rester portable :
   aucun binaire natif à compiler, mais coût CPU légèrement supérieur.
3. **TLS des équipements** : `*_VERIFY_TLS=false` est autorisé pour les
   certificats internes. Ce choix doit être documenté dans votre SSP.
4. **Le rate limit est en mémoire** : en multi-instances, il faut Redis.
5. **Les workers Cloudflare n'ont pas été déployés** dans le cadre de ce
   dépôt ; leur code compile, leur comportement en production reste à valider.
6. **`DEPLOY_DRY_RUN=true` par défaut** : aucun déploiement réel n'est possible
   sans modification explicite de l'environnement.
7. **Le rate limit est en mémoire** et le confinement de chemin dépend d'une
   racine configurée (`REPORTS_DIR`, `AUDIT_IMPORT_ROOT`) : mal configurées,
   elles élargissent la surface plutôt que de la réduire.
8. **`npm audit` ne voit que les avis publiés.** Aucun test de pénétration n'a
   été mené : l'absence d'avis n'est pas une preuve d'absence de faille.

## 4. Ce que nous ne promettons pas

* Aucune conformité CMMC n'est certifiée par ce logiciel. Il produit des
  preuves ; la certification est prononcée par un C3PAO.
* Aucun test de pénétration n'a été réalisé sur cette pile.
* Aucun test de charge : les dimensionnements annoncés sont des ordres de
  grandeur, pas des mesures.
