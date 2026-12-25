output "wazuh_manager" {
  description = "IP du manager Wazuh utilisée par les agents"
  value       = var.wazuh_manager_ip
}

output "agent_network" {
  description = "CIDR des postes supervisés"
  value       = var.agent_network
}

output "binary_hashes" {
  description = "Empreintes SHA-256 des binaires distribués par le dépôt"
  value       = local.binary_hashes
}

output "wazuh_module_summary" {
  value = module.wazuh_server.summary
}

output "pfsense_module_summary" {
  value = module.pfsense.summary
}
