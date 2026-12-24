# Politique de sécurité du pipeline

La politique est du code : `security/policy.yaml`, appliqué par `scripts/gate.py`.

## Seuils

| Sévérité | Maximum toléré | Délai de correction |
|---|---|---|
| Critique | 0 | 2 jours |
| Haute | 0 | 7 jours |
| Moyenne | 10 | 30 jours |
| Basse | sans limite | 90 jours |

Un secret détecté est toujours critique. Une attaque réussie dans les tests de sécurité est haute.
Checkov (version libre) ne donne pas de sévérité : ses constats comptent comme moyens.

## Principes

- **Bloquer en cas de doute.** Un rapport absent ou illisible bloque la livraison.
- **Ne bloquer que sur ce qui est corrigeable.** Une CVE sans correctif publié est affichée, sans bloquer.
- **Deux gates.** Le premier évite de déployer du code déjà refusé, le second intervient après le DAST.
- **Licences.** Les licences restrictives bloquent, sauf la LGPL (psycopg), acceptée pour un simple import.

## Exceptions

Une exception exige un outil, une règle, un emplacement, une raison, un responsable et une date
d'expiration, à 90 jours au plus. Expirée ou incomplète, elle bloque la livraison. Elle passe par une pull request
approuvée par un responsable (`CODEOWNERS`).

## Triage

1. Qualifier sous un jour ouvré : vrai positif, faux positif ou risque accepté.
2. Prioriser : exposition réelle, puis score EPSS et présence dans le catalogue KEV, puis CVSS.
3. Corriger dans le délai et ajouter un test qui rejoue l'attaque.
4. Mesurer : `python scripts/mttr.py <dossier des gate-*.json>` calcule le temps moyen de correction.
