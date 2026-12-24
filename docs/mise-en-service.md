# Mise en service sur GitHub

Le workflow a été validé par `actionlint` et `zizmor`, et toutes les étapes d'analyse ont été exécutées en local.
Il n'a pas encore tourné sur GitHub : la première exécution est à faire avec ces étapes.

1. Créer un dépôt **public** nommé `securenotes` (sur un compte gratuit, les règles de branche et l'approbation
   de l'environnement ne sont pas disponibles pour un dépôt privé).
2. Remplacer `PROPRIETAIRE` par le nom du compte :
   ```bash
   grep -rl PROPRIETAIRE .github deploy | xargs sed -i 's/PROPRIETAIRE/mon-compte/g'
   ```
   Dans `deploy/`, le nom du registre `ghcr.io/...` doit être en minuscules.
3. Pousser le code :
   ```bash
   git init -b main && git add -A && git commit -S -m "Version initiale"
   git remote add origin https://github.com/mon-compte/securenotes.git && git push -u origin main
   ```
   `-S` signe le commit : configurer d'abord une clé SSH ou GPG de signature dans GitHub.
4. **Settings > Environments** : créer `production` avec au moins un « Required reviewer ».
5. **Settings > Rules > Rulesets > Import a ruleset** : importer `.github/rulesets/main.json`.
   Seul sur le projet ? Mettre `required_approving_review_count` à 0, et `require_code_owner_review` et
   `require_last_push_approval` à `false`, sinon aucune pull request ne pourra être fusionnée.
6. **Settings > Actions > General** : « Read repository contents » par défaut, et exiger une approbation pour
   les workflows des contributeurs externes.
7. **Settings > Code security** : activer Secret scanning, Push protection et le signalement privé.
8. Facultatif : secret `SLACK_WEBHOOK_URL` pour les notifications.

## Adopter progressivement

Lancer d'abord le workflow à la main avec `mode: audit` (il signale sans bloquer), corriger, puis rester en
`enforce`. Le mode audit ne peut jamais publier : la publication exige un `push` sur `main`.

## Production (Argo CD)

```bash
kubectl apply -f deploy/kyverno/verify-image-keyless.yaml
kubectl apply -f deploy/argocd/application.yaml
```

Le secret `securenotes-secrets` (clés `SECRET_KEY`, `DATABASE_URL`, `POSTGRES_PASSWORD`) doit exister dans
l'espace de noms `production`. Il est créé hors de Git. Kyverno et Argo CD doivent être installés.
