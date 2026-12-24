# Contrôles appliqués : OWASP Top 10 CI/CD

« Vérifié » : preuve obtenue en exécutant le contrôle. « À activer » : fourni, dépend de GitHub ou du cluster cible.

| Risque | Contrôle | Où | État |
|---|---|---|---|
| SEC-1 Contrôle de flux insuffisant | Branche protégée, revue, gates obligatoires, approbation avant production | `rulesets/main.json`, environnement `production` | À activer |
| SEC-2 Gestion des identités | `permissions: {}` par défaut, droits par job, CODEOWNERS | `devsecops.yml` | Vérifié (zizmor) ; CODEOWNERS à activer |
| SEC-3 Abus de la chaîne de dépendances | Versions et empreintes figées, délai de 7 jours avant mise à jour | `requirements.txt`, `dependabot.yml` | Vérifié ; Dependabot à activer |
| SEC-4 Exécution de pipeline empoisonné | Pas de `pull_request_target`, aucun secret ni droit d'écriture sur une pull request | `devsecops.yml` | Vérifié (zizmor) |
| SEC-5 Contrôle d'accès du pipeline | Le runner n'a aucun accès au cluster de production (GitOps) | `promote.sh`, `argocd/` | Promotion vérifiée ; Argo CD à activer |
| SEC-6 Hygiène des secrets | Gitleaks sur tout l'historique, signature sans clé par OIDC, secrets générés par Terraform | `ci.sh`, `main.tf` | Vérifié ; OIDC à activer |
| SEC-7 Configuration système | Runners éphémères hébergés, k3s recréé à chaque exécution | `devsecops.yml`, `staging.sh` | Cluster vérifié |
| SEC-8 Services tiers | Actions épinglées par SHA, outils téléchargés avec empreinte vérifiée | `tools.env`, `install-tools.sh` | Vérifié (empreinte falsifiée refusée) |
| SEC-9 Intégrité des artefacts | Image signée, SBOM et provenance attestés, admission Kyverno | `staging.sh`, `kyverno/` | Vérifié en préproduction ; Sigstore à activer |
| SEC-10 Journalisation | Rapports conservés, métriques Prometheus, tableau de bord Grafana | `metrics.py`, `monitoring/` | Vérifié |

Limite connue : les règles Semgrep (`p/python`, `p/flask`, `p/owasp-top-ten`) sont téléchargées à chaque
exécution et ne sont donc pas figées. Les scripts Terraform gardent les mots de passe dans l'état local, acceptable
pour un cluster jetable, pas pour la production.
