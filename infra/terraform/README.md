# Terraform

```bash
terraform init
terraform validate      # ne contacte aucun cloud pour ce module
terraform plan          # vérifie les empreintes des binaires
```

## Ce que ce module fait

* vérifie par `local-exec` que `scripts/sysmon/sysmon64.exe` et
  `scripts/wazuh/wazuh-agent-4.7.3-1.msi` n'ont pas été remplacés
  (comparaison SHA-256) ;
* génère `ossec-manager.conf` et un script d'inscription d'agent ;
* génère le modèle de règle d'isolation pfSense.

## Ce que ce module ne fait pas

* **Aucun `apply` n'a été réalisé** : il n'y a pas de compte cible dans ce dépôt.
* Il ne provisionne ni VM, ni pfSense, ni Cloudflare : ces ressources sont
  décrites dans `docs/DEPLOYMENT.md` (procédure manuelle) et
  `cloudflare/workers/*/wrangler.toml` (workers).
* L'application des règles pfSense reste manuelle ou via le backend, avec
  rollback horodaté — jamais par Terraform, pour garder une trace dans la
  chaîne d'audit applicative.
