################################################################################
# Module pfsense
# Produit les artefacts d'isolation réseau (alias d'isolation, règle de blocage
# egress) et la politique de sortie. Rien n'est appliqué automatiquement :
# l'application passe par l'API REST v2 côté backend, avec rollback horodaté.
################################################################################

variable "api_url" { type = string }
variable "agent_cidr" { type = string }
variable "environment" { type = string }

locals {
  isolation_rule = templatefile("${path.module}/templates/isolation-rule.tftpl", {
    agent_cidr  = var.agent_cidr
    environment = var.environment
  })
}

resource "local_file" "isolation_rule" {
  filename = "${path.module}/generated/isolation-rule.xml"
  content  = local.isolation_rule
}

output "summary" {
  value = {
    api_url        = var.api_url
    agent_cidr     = var.agent_cidr
    generated_file = local_file.isolation_rule.filename
    note           = "Application via POST /api/v2/firewall/aliases + /firewall/rules, jamais automatique"
  }
}
