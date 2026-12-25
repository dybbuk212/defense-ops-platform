# Revue de la proposition d'intégration « v4.3 » (assistant + moteur + SSP)

Une proposition externe livrait trois composants « prêts pour la production » :
un assistant de déploiement React, un moteur d'exécution WinRM Node et deux
documents C3PAO (`SSP-v4.3.md`, `POAM-v4.3-template.csv`). Ce document enregistre
ce qui a été **exécuté** pour la vérifier, ce qui a été retenu, et ce qui a été
refusé — avec la sortie observée, pas une opinion.

## 1. Ce qui a été retenu

| Élément de la proposition | Ce qui est livré |
|---|---|
| Options v4.3 dans l'assistant (FIPS, proxy, bastion) | `POST /api/deploy/plan` + page `/deploy` (voir `docs/DEPLOY-WIZARD.md`) |
| Blocage si le bastion n'est pas configuré | blocage serveur (`BASTION_IP_INVALID`), pas seulement un `disabled` côté React |
| Validation conditionnelle proxy / bastion | schémas zod `.strict()` + règles du service de plan |
| Avertissement d'impact FIPS | conservé, complété (Kerberos/RC4) |
| Rappel que l'isolation est irréversible sans secours | conservé et rattaché au comportement réel du script (`RECOVERY_EGRESS.txt`, sonde préalable) |

## 2. Ce qui a été refusé, et la preuve

| Affirmation / code proposé | Vérification exécutée | Résultat |
|---|---|---|
| `ip: z.string().ip()` | `node -e "z.string().ip()"` sous zod 4.6.7 | `TypeError: z.string(...).ip is not a function` — l'équivalent est `z.ipv4()` |
| `INSERT INTO deployments (hostname, run_id, proof_path, created_at)` | `\d deployments` sur la base migrée | `run_id`, `proof_path`, `created_at` **n'existent pas** ; colonnes réelles : `id, hostname, profile, mode, status, requested_by, requested_at, finished_at, detail` |
| `-EnableStrictCertRevocation` | lecture du bloc `param()` du script v4.3 | paramètre inexistant : le contrôle `Certificate_Revocation_WININET` est **toujours** évalué, sans commutateur |
| `from '../config/logger'` | arborescence réelle | le logger est `src/services/logger.ts` (`childLogger`) ; aucun `config/logger` |
| `require('crypto').randomBytes(4)` dans un module ESM | exécution d'un fichier `.mjs` en `"type":"module"` | `ReferenceError: require is not defined in ES module scope` |
| `import { Card } from '@/components/ui/card'`, `Select`, `Checkbox`, `Alert`, `ScrollArea` | `ls frontend/src/components/ui` + `tsconfig` | seuls `Badge, Button, Card, Loading, Modal, Stat, Table` existent (majuscules), aucun alias `@/` n'est configuré : le fichier ne compile pas |
| `execSync('winrm id -r:… -p:<mot de passe>')` et `ConvertTo-SecureString "<mot de passe>" -AsPlainText` | revue + `ps` | le mot de passe apparaît **dans la ligne de commande** (visible dans la table des processus) et permet une injection PowerShell : refusé |
| Journal d'exécution simulé (`setInterval`, `[OK] Audit completed. 42 controls compliant, 17 require changes`) | lecture du code | aucune de ces valeurs n'est mesurée : fabrique de preuve, refusé |
| Tuiles « FIPS 12/65 endpoints », « proxy 8/65 », « bastion 5 endpoints » | `SELECT count(*) FROM agents` | 3 agents en base, et aucune colonne FIPS/proxy/bastion par poste : chiffres inventés, refusés |
| `SSP-v4.3.md` avec « ✅ Implemented » pour Cloudflare Access MFA, LAPS via GPO, FIPS forcé | état du dépôt | ces éléments ne sont pas déployés : un SSP signé là-dessus serait faux devant un C3PAO (voir `docs/SECURITE-DEPENDANCES.md` § A.6) |
| `POAM-v4.3-template.csv` avec échéances 2027, responsables nommés et 15 entrées organisationnelles | règle du dépôt | on n'invente ni propriétaire ni échéance : le POA&M généré laisse `____` et liste les 22 pratiques organisationnelles sans dates |

## 3. Défauts trouvés **dans ce dépôt** en faisant le travail

La revue d'un patch externe est utile surtout pour ce qu'elle révèle chez soi.
Quatre défauts réels ont été trouvés et corrigés :

1. **Le profil `DefenseStandard` appelait le script avec deux paramètres
   inexistants** (`-OutputDirectory`, `-NonInteractive`) : la commande aurait
   échoué sur le poste. Corrigé en `-OutputRoot`, sans `-NonInteractive`.
2. **Le guide du script documentait six paramètres inventés** (`-OutputDirectory`,
   `-NonInteractive`, `-FipsMode`, `-Strict`, `-WazuhForward`, profil
   `ServerHardened`). Réécrit sur le bloc `param()` réel.
3. **Le guide affirmait que `-Mode Apply` exige `-Force`** (« sinon code 2, aucune
   modification »). Faux et dangereux : `-Force` ne sert qu'à contourner le refus
   Defender (AV tiers) et le refus d'isolation quand le bastion ne répond pas. Un
   lecteur pouvait croire `Apply` inoffensif par défaut.
4. **Le commentaire du client WinRM affirmait que `winrm-client` n'existe pas sur
   npm.** Il existe (`winrm-client@0.0.12`). La justification est réécrite sur le
   vrai motif : client 0.x non éprouvé ici, nous préférons `node:https`.

Le test `backend/tests/unit/deploy-plan.test.ts` (12 tests) verrouille les points
1 à 3 : il compare les drapeaux émis **et** les drapeaux documentés au bloc
`param()` du script.

## 4. Limites de cette revue

`pwsh` n'est pas disponible dans cet environnement : les scripts PowerShell n'ont
pas été re-parsés ici, et le refus d'un paramètre inconnu par PowerShell n'a pas
été rejoué en direct. Les vérifications ci-dessus sont donc statiques (bloc
`param()`, code, schéma de base) ou exécutées en Node — elles suffisent à établir
qu'un drapeau n'existe pas, mais pas à certifier un déploiement réel.
