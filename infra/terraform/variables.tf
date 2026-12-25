# Les variables sont déclarées dans main.tf (fichier unique volontairement
# lisible). Ce fichier existe pour respecter la convention Terraform et
# accueillir les futures variables de fournisseur cloud.
variable "cloudflare_account_id" {
  type        = string
  description = "Identifiant de compte Cloudflare (vide = workers gérés hors Terraform)"
  default     = ""
  sensitive   = false
}

variable "tags" {
  type        = map(string)
  description = "Étiquettes communes à toutes les ressources"
  default     = {}
}
