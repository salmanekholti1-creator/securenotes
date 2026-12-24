# SecureNotes : chaîne CI/CD sécurisée (PFA DevSecOps)

Une application de notes (web, API, PostgreSQL) livrée par une chaîne qui détecte les failles, bloque les
livraisons non conformes et se protège elle-même.

```mermaid
flowchart LR
  A[Commit] --> B[Pre-commit : secrets, lint, SAST rapide]
  B --> C[Secrets, tests, SAST, SCA, IaC]
  C --> D[Image, scan, SBOM]
  D --> E{Gate statique}
  E -- OK --> F[Préproduction k3s : image signée, Terraform, Helm]
  F --> G[DAST OWASP ZAP authentifié]
  G --> H{Gate final}
  H -- OK --> I[Publication GHCR, signature, provenance]
  I --> J[Approbation, branche gitops, Argo CD]
  E -- KO --> X[Blocage et notification]
  H -- KO --> X
```

## Essayer l'application

```bash
export DB_PASSWORD=$(openssl rand -hex 16) SECRET_KEY=$(openssl rand -hex 32)
docker compose up --build        # http://127.0.0.1:8000
```

## Rejouer toute la chaîne sur son poste

Prérequis : Linux ou WSL2 (amd64), Docker, Python 3.13, `jq`, `curl`, `unzip`, `openssl`, 6 Go de mémoire libre.

```bash
python3.13 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements.txt -r requirements-dev.txt
scripts/install-tools.sh trivy syft gitleaks hadolint actionlint kubeconform helm kubectl terraform cosign checkov
scripts/local.sh                 # tout, jusqu'au gate final
scripts/ci.sh sast               # ou une seule étape
scripts/staging.sh down          # arrêter la préproduction
```

Les résultats arrivent dans `reports/` ; ouvrir `reports/tableau-de-bord.html`.
La CI exécute les mêmes scripts : un résultat local et un résultat distant sont comparables.

## Organisation

| Dossier | Contenu |
|---|---|
| `app/`, `tests/` | Application et tests (fonctionnels, sécurité, gate) |
| `.github/workflows/devsecops.yml` | Pipeline principal |
| `.github/workflows/veille.yml` | Recherche nocturne de nouvelles CVE, OpenSSF Scorecard |
| `scripts/ci.sh` | Étapes d'analyse |
| `scripts/gate.py`, `security/policy.yaml` | Quality gate et sa politique |
| `scripts/staging.sh` | Préproduction éphémère : k3s, Kyverno, Cosign, Terraform, Helm |
| `deploy/` | Chart Helm, Terraform, politiques Kyverno, Argo CD, Prometheus et Grafana |
| `demo/` | Version volontairement vulnérable et matrice d'efficacité |
| `docs/` | Guides, politique, contrôles OWASP CI/CD, preuves |

## Documentation

- [Mise en service sur GitHub](docs/mise-en-service.md)
- [Guide du développeur](docs/guide-developpeur.md)
- [Politique de sécurité du pipeline](docs/politique-securite.md)
- [Contrôles OWASP Top 10 CI/CD](docs/controles-cicd.md)
- [Scénario de démonstration](docs/demonstration.md)
- [Résultats des tests avant / après](docs/resultats.md)
