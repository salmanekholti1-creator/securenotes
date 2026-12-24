# Résultats des tests avant / après

Mesures du 24 décembre 2026 sur une machine Linux à 2 cœurs, avec les scripts du dépôt. Les deux versions passent dans
la même chaîne avec les mêmes outils. Preuves : `docs/preuves/`.

## Ce que voit chaque pipeline

| | Pipeline classique | Pipeline DevSecOps |
|---|---|---|
| Version vulnérable | **Vert** : 7 tests sur 7 réussis | **Bloquée** : 238 critiques, 2 799 hautes |
| Version corrigée | Vert | **Autorisée** : 0 critique, 0 haute, 4 moyennes, 2 basses |

## Constats retenus par outil (critiques / hautes / moyennes / basses)

| Outil | Avant | Après |
|---|---|---|
| Gitleaks (secrets) | 2 / 0 / 0 / 0 | 0 |
| Semgrep (SAST) | 0 / 10 / 2 / 0 | 0 |
| Bandit (SAST) | 0 / 2 / 5 / 2 | 0 |
| Tests de sécurité | 0 / 12 / 0 / 0 | 0 |
| Trivy, dépendances Python | 1 / 13 / 19 / 2 | 0 |
| Trivy, image | 235 / 2 754 / 9 109 / 2 570 | 0 |
| Trivy, configuration | 0 / 3 / 4 / 16 | 0 / 0 / 1 / 2 |
| Checkov | 0 / 0 / 20 / 0 | 0 / 0 / 3 / 0 |
| Hadolint | 0 / 1 / 2 / 0 | 0 |
| Licences | 0 / 1 / 1 / 2 | 0 |
| OWASP ZAP (DAST) | 0 / 3 / 3 / 3 | 0 |

À lire avec prudence : presque tout le volume vient des paquets système de l'image `python:3.9` complète, comptés une
fois par paquet et par CVE. Beaucoup ne sont pas exploitables ici. Le même défaut peut aussi être vu par plusieurs
outils. L'écart le plus parlant est celui des 12 attaques réussies, passées à 0.

## Attaques rejouées

13 tests de sécurité ont été lancés sur la version vulnérable : 12 attaques réussissent, 1 échoue. Sur la version
corrigée, les 14 tests passent (le quatorzième a été ajouté après l'alerte de ZAP sur le JSON).

## Efficacité : une seule faille injectée à la fois

| Faille | Détectée par | Détection |
|---|---|---|
| Clé AWS dans le code | gitleaks | 0,9 s |
| Injection SQL | semgrep | 11,3 s |
| Accès aux notes d'autrui (IDOR) | semgrep | 12,0 s |
| Commande shell injectable | bandit, semgrep | 11,3 s |
| XSS stockée | tests-securite | 5,9 s |
| En-têtes de sécurité retirés | tests-securite | 5,9 s |
| Dépendance vulnérable (PyYAML 5.3.1) | trivy-deps | 0,3 s |
| Conteneur exécuté en root | trivy-config | 6,7 s |
| Conteneur Kubernetes privilégié | trivy-config | 6,1 s |
| Action GitHub non épinglée | zizmor | 5,8 s |

Les 10 failles sont bloquées. Le temps est celui de l'étape qui détecte, sans l'attente d'un runner.

Limite observée : une commande shell écrite avec `__import__("subprocess")` au lieu d'un `import` normal a échappé à
Semgrep et à Bandit. Le SAST aide contre les erreurs, pas contre un développeur malveillant : la revue reste nécessaire.

## Durée

| Étape | Secondes |
|---|---|
| lint | 0,7 |
| secrets | 0,7 |
| tests | 4,4 |
| tests-securite | 5,1 |
| sast | 8,4 |
| sca | 0,3 |
| iac | 5,5 |
| image | 6,9 |
| gate-statique | 0,1 |
| dast | 178,4 |
| gate-final | 0,1 |

Le total cumulé est de 210 s, dont 85 % pour le DAST. Il ne compte pas le démarrage du cluster ni les téléchargements, et
l'image profite du cache Docker (23,7 s lors de la première construction). Sur GitHub, les analyses statiques tournent en
parallèle : le développeur attend surtout la plus longue.

## Admission dans le cluster

| Essai | Réponse |
|---|---|
| Image signée par le pipeline | Acceptée |
| Image non signée du même registre | Refusée par Kyverno |
| Image d'un registre externe | Refusée par Kyverno |
| Conteneur privilégié | Refusé par Pod Security |

## Ce que la chaîne a trouvé dans notre propre code

- Semgrep a bloqué une lecture XML non protégée dans le script du quality gate. Le rapport est passé en JSON.
- ZAP a signalé une XSS dans une réponse JSON. Vérification faite, c'était un faux positif ; l'API échappe
  maintenant les chevrons.

Sur la version corrigée, ZAP a donc donné 1 alerte haute fausse au premier passage, et 0 au second.

## Temps de correction (MTTR)

Il n'est pas chiffré ici : il dépend du travail réel de l'équipe. `scripts/mttr.py` le calcule à partir des fichiers
`gate-*.json` de plusieurs exécutions :

```bash
gh run list --workflow DevSecOps --limit 50 --json databaseId --jq '.[].databaseId' |
  xargs -I{} gh run download {} --name gate-statique --dir historique/{}
python scripts/mttr.py historique
```
