################################################################################
# Module wazuh-server
# Génère la configuration de référence du manager et le script d'inscription
# des agents. Aucun état distant n'est créé : le manager est supposé déjà
# installé (VM ou appliance) et ce module produit les artefacts de configuration.
################################################################################

variable "manager_ip" { type = string }
variable "agent_cidr" { type = string }
variable "environment" { type = string }

locals {
  manager_conf = templatefile("${path.module}/templates/ossec-manager.conf.tftpl", {
    manager_ip  = var.manager_ip
    agent_cidr  = var.agent_cidr
    environment = var.environment
  })
}

resource "local_file" "manager_conf" {
  filename        = "${path.module}/generated/ossec-manager.conf"
  content         = local.manager_conf
  file_permission = "0640"
}

resource "local_file" "agent_enroll_ps1" {
  filename = "${path.module}/generated/enroll-agent.ps1"
  content  = <<-EOT
    # Inscription d'un agent Wazuh — exécuter en administrateur sur le poste.
    $ErrorActionPreference = 'Stop'
    $msi = Join-Path $PSScriptRoot 'wazuh-agent-4.7.3-1.msi'
    if (-not (Test-Path $msi)) { throw "MSI absent : $msi" }
    $expected = 'd3a9f3a4a4705fa90860b388b9e358a341235ff8b911096094598b8c17209eeb'
    $actual = (Get-FileHash $msi -Algorithm SHA256).Hash.ToLower()
    if ($actual -ne $expected) { throw "Empreinte MSI non conforme : $actual" }
    Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /qn WAZUH_MANAGER='${var.manager_ip}' WAZUH_REGISTRATION_SERVER='${var.manager_ip}'" -Wait
    Restart-Service WazuhSvc
    (Get-Service WazuhSvc).Status
  EOT
}

output "summary" {
  value = {
    manager_ip = var.manager_ip
    agent_cidr = var.agent_cidr
    files      = [local_file.manager_conf.filename, local_file.agent_enroll_ps1.filename]
  }
}
