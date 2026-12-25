################################################################################
# Infrastructure DefenseCompliance
#
# ⚠️ Ce module n'a PAS été appliqué : aucun `terraform apply` n'a été exécuté
# dans le cadre de ce dépôt (pas de compte cloud cible). Il est fourni comme
# point de départ relu, avec `terraform validate` documenté comme pré-requis.
#
# Ce qui est écrit ici est volontairement minimal et sans dépendance à un
# fournisseur précis pour les postes : les binaires (Sysmon, agent Wazuh) sont
# distribués par le dépôt, pas par le cloud.
################################################################################

terraform {
  required_version = ">= 1.7.0"
  required_providers {
    null = { source = "hashicorp/null", version = "~> 3.2" }
    local = { source = "hashicorp/local", version = "~> 2.5" }
  }
}

variable "environment" {
  type        = string
  description = "Nom de l'environnement (lab, preprod, prod)"
  default     = "lab"
}

variable "wazuh_manager_ip" {
  type        = string
  description = "Adresse du manager Wazuh (celle que les agents joignent)"
  default     = "10.0.0.10"
}

variable "pfsense_api_url" {
  type        = string
  description = "URL de l'API REST pfSense v2"
  default     = "https://10.0.0.1/api/v2"
}

variable "agent_network" {
  type        = string
  description = "CIDR du réseau des postes supervisés"
  default     = "10.0.10.0/24"

  validation {
    condition     = can(cidrhost(var.agent_network, 0))
    error_message = "agent_network doit être un CIDR valide (ex. 10.0.10.0/24)."
  }
}

locals {
  tags = {
    project     = "defensecompliance"
    environment = var.environment
    managed_by  = "terraform"
  }
  # Empreintes attendues des binaires distribués — vérifiées avant tout déploiement.
  binary_hashes = {
    sysmon64 = "b77c0b98fc1badcc362d2a11df45f55361d54dc1b73b38e77d29a9bf1dea9b5a"
    wazuh_msi = "d3a9f3a4a4705fa90860b388b9e358a341235ff8b911096094598b8c17209eeb"
  }
}

module "wazuh_server" {
  source      = "./modules/wazuh-server"
  manager_ip  = var.wazuh_manager_ip
  agent_cidr  = var.agent_network
  environment = var.environment
}

module "pfsense" {
  source      = "./modules/pfsense"
  api_url     = var.pfsense_api_url
  agent_cidr  = var.agent_network
  environment = var.environment
}

# Vérification locale des binaires : échoue si un fichier a été remplacé.
resource "null_resource" "verify_binaries" {
  triggers = {
    sysmon = local.binary_hashes.sysmon64
    wazuh  = local.binary_hashes.wazuh_msi
  }

  provisioner "local-exec" {
    interpreter = ["bash", "-c"]
    command     = <<-EOT
      set -eu
      test "$(sha256sum ../scripts/sysmon/sysmon64.exe | cut -d' ' -f1)" = "${local.binary_hashes.sysmon64}" || { echo "Sysmon non conforme"; exit 1; }
      test "$(sha256sum ../scripts/wazuh/wazuh-agent-4.7.3-1.msi | cut -d' ' -f1)" = "${local.binary_hashes.wazuh_msi}" || { echo "MSI Wazuh non conforme"; exit 1; }
      echo "Binaires conformes."
    EOT
  }
}
