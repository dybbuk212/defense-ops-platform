# Documentation

| Document | À lire quand… |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | vous voulez comprendre les flux et les frontières de confiance |
| [DEPLOYMENT.md](DEPLOYMENT.md) | vous installez la pile (Docker ou manuel) |
| [SSP.md](SSP.md) | vous préparez le plan de sécurité système |
| [POAM.md](POAM.md) | vous pilotez les remédiations |
| [C3PAO-AUDIT-GUIDE.md](C3PAO-AUDIT-GUIDE.md) | un auditeur arrive dans 30 jours |
| [TELEMETRY-INGESTION.md](TELEMETRY-INGESTION.md) | télémétrie Suricata/FIPS, Velociraptor, IA locale, OSCAL bundle (v2.5.0) |
| [VERIFICATION.md](VERIFICATION.md) | vous voulez voir ce qui a réellement été exécuté |
| [SECURITE-DEPENDANCES.md](SECURITE-DEPENDANCES.md) | dépendances, avis npm et revue d'un patch externe |
| [SECRETS.md](SECRETS.md) | où vivent les secrets, comment les tourner |
| [CODE-SCANNING.md](CODE-SCANNING.md) | alertes CodeQL/Dependabot : corrections, motifs, limites |
| [OPS-CONSOLE.md](OPS-CONSOLE.md) | console d'exploitation : source de chaque panneau, mode hors ligne |
| [DEPLOY-WIZARD.md](DEPLOY-WIZARD.md) | vous déployez le script v4.3 sur un poste |
| [REVUE-INTEGRATION-v4.3.md](REVUE-INTEGRATION-v4.3.md) | vous voulez savoir ce qui a été refusé d'un patch externe, et pourquoi |
| [RUNBOOKS/](RUNBOOKS/) | il se passe quelque chose de grave |

## Diagrammes

| Fichier | Contenu |
|---|---|
| `diagrams/architecture.png` | composants et flux |
| `diagrams/data-flow.png` | du poste au rapport, chaîne de preuve |
| `diagrams/incident-flow.png` | phases NIST 800-61 et garde-fous |

## Captures d'écran

| Fichier | Écran |
|---|---|
| `screenshots/dashboard.png` | tableau de bord (données réelles importées) |
| `screenshots/incidents.png` | liste des incidents |
| `screenshots/agents.png` | flotte supervisée |
| `screenshots/traffic.png` | trafic et isolation |
| `screenshots/reports.png` | génération de rapports |
| `screenshots/admin-ai.png` | assistant IA et garde-fous |
| `screenshots/screenshot-overview.png` | interface v1.0.0 (plan d'exécution) |
| `screenshots/screenshot-guardrail.png` | refus 422 de la v1.0.0 (bastion ≠ Wazuh) |

## Convention d'écriture

* Le code et la documentation sont en **français** ; les identifiants techniques
  (noms de tables, routes, codes d'erreur) restent en anglais.
* Toute affirmation non vérifiée est écrite en gras avec la mention
  « non exécuté » ou « non testé ». Pas de promesse au conditionnel.
* Les chiffres cités dans la documentation doivent être reproductibles par une
  commande présente dans le dépôt.
