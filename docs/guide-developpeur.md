# Guide du développeur

## Au quotidien

1. Créer une branche courte depuis `main` (trunk-based), puis `pre-commit install` une seule fois.
2. Coder et committer : les secrets, le lint et le SAST rapide sont vérifiés avant chaque commit.
3. Ouvrir une pull request. Le résumé du quality gate s'affiche dans l'onglet « Summary » de l'exécution.
4. Corriger, faire relire, fusionner. La production attend une approbation.

## Le gate bloque : que faire ?

| Outil | Réaction |
|---|---|
| gitleaks | **Révoquer le secret d'abord.** Le supprimer du code ne suffit pas, il reste dans l'historique Git. |
| semgrep, bandit | Lire la règle et corriger. Requêtes SQL : toujours des paramètres `%s`. |
| tests-securite | Une attaque connue réussit : le nom du test dit laquelle. |
| trivy-deps | Modifier `requirements.in`, puis régénérer les empreintes (voir plus bas). |
| trivy-image | Mettre à jour le digest de l'image de base dans `Dockerfile`. |
| trivy-config, checkov, hadolint | Corriger le Dockerfile, le chart Helm ou Terraform. |
| zizmor | Épingler l'action par SHA complet, réduire les permissions. |
| zap | Ouvrir `zap.html` : la requête exacte y figure. |
| Rapport absent | Le scanner est en panne. Relancer, ne jamais retirer le rapport de la politique. |

Reproduire en local : `scripts/ci.sh <étape>`, puis `scripts/ci.sh gate statique`.

## Mettre à jour une dépendance

```bash
pip install uv
uv pip compile --generate-hashes --python-version 3.13 --universal requirements.in -o requirements.txt
uv pip compile --generate-hashes --python-version 3.13 --universal requirements-dev.in -o requirements-dev.txt
```

## Faux positif

1. Vérifier à la main que l'attaque échoue.
2. Préférer une correction qui supprime l'alerte. Exemple réel : ZAP signalait une XSS dans une réponse JSON.
   L'API échappe désormais `<`, `>` et `&`, ce qui la protège aussi en cas d'erreur de type de contenu.
3. Sinon, ajouter une exception datée dans `security/policy.yaml`, relue comme du code.
