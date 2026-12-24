# Préproduction : espace de noms durci, quotas, secrets générés et release Helm.

resource "kubernetes_namespace_v1" "env" {
  metadata {
    name = var.namespace
    labels = {
      # Pod Security Standards : tout pod non conforme au profil « restricted » est refusé.
      "pod-security.kubernetes.io/enforce" = "restricted"
      "pod-security.kubernetes.io/warn"    = "restricted"
      "securenotes/signature"              = "obligatoire"
    }
  }
}

resource "kubernetes_resource_quota_v1" "env" {
  metadata {
    name      = "quota"
    namespace = kubernetes_namespace_v1.env.metadata[0].name
  }
  spec {
    hard = {
      "pods"            = "10"
      "limits.cpu"      = "4"
      "limits.memory"   = "4Gi"
      "requests.cpu"    = "2"
      "requests.memory" = "2Gi"
    }
  }
}

resource "random_password" "db" {
  length  = 32
  special = false
}

resource "random_password" "session" {
  length  = 64
  special = false
}

resource "kubernetes_secret_v1" "app" {
  metadata {
    name      = "securenotes-secrets"
    namespace = kubernetes_namespace_v1.env.metadata[0].name
  }
  data = {
    SECRET_KEY        = random_password.session.result
    POSTGRES_PASSWORD = random_password.db.result
    DATABASE_URL      = "postgresql://securenotes:${random_password.db.result}@securenotes-db:5432/securenotes"
  }
}

resource "helm_release" "app" {
  name      = "securenotes"
  namespace = kubernetes_namespace_v1.env.metadata[0].name
  chart     = "${path.module}/../../helm/securenotes"
  timeout   = 240
  # atomic : retour arrière automatique si le déploiement n'est pas sain dans le délai.
  atomic = true

  set = [
    { name = "image.repository", value = var.image_repository },
    { name = "image.digest", value = var.image_digest },
    { name = "replicas", value = tostring(var.replicas) },
    { name = "existingSecret", value = kubernetes_secret_v1.app.metadata[0].name },
  ]
}

output "namespace" {
  description = "Espace de noms déployé"
  value       = kubernetes_namespace_v1.env.metadata[0].name
}
