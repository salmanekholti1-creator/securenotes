## Quality gate final : livraison AUTORISÉE

Tous les seuils sont respectés.

| Critique | Haute | Moyenne | Basse |
|---|---|---|---|
| 0 | 0 | 4 | 2 |

| Sévérité | Outil | Règle | Emplacement | Correctif |
|---|---|---|---|---|
| MEDIUM | checkov | CKV_K8S_35 | `helm/securenotes.yaml:Deployment.staging.securenotes` |  |
| MEDIUM | checkov | CKV_K8S_35 | `helm/securenotes.yaml:StatefulSet.staging.securenotes-db` |  |
| MEDIUM | checkov | CKV_K8S_40 | `helm/securenotes.yaml:StatefulSet.staging.securenotes-db` |  |
| MEDIUM | trivy-config | KSV-0125 | `helm/securenotes.yaml:95` |  |
| LOW | trivy-config | KSV-0020 | `helm/securenotes.yaml:152` |  |
| LOW | trivy-config | KSV-0021 | `helm/securenotes.yaml:152` |  |
