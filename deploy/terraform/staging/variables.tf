variable "kubeconfig" {
  description = "Chemin du kubeconfig du cluster de préproduction"
  type        = string
}

variable "namespace" {
  description = "Espace de noms cible"
  type        = string
  default     = "staging"
}

variable "image_repository" {
  description = "Dépôt de l'image, sans balise"
  type        = string
}

variable "image_digest" {
  description = "Digest signé de l'image (sha256:...)"
  type        = string
  validation {
    condition     = can(regex("^sha256:[0-9a-f]{64}$", var.image_digest))
    error_message = "Seul un digest sha256 complet est accepté, jamais une balise."
  }
}

variable "replicas" {
  description = "Nombre de réplicas de l'application"
  type        = number
  default     = 1
}
