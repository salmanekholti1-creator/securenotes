# Scénario de démonstration (10 minutes)

Tout peut être montré en local. Lancer `scripts/local.sh` **avant** la soutenance : la première exécution
télécharge plusieurs gigaoctets (ZAP surtout).

1. **Le problème (2 min).** `cp -r . /tmp/vuln && demo/appliquer.sh /tmp/vuln`, puis dans `/tmp/vuln` lancer
   l'application (`docker compose up --build`, voir le README). Les tests fonctionnels sont verts, pourtant une
   recherche suffit pour lister les comptes de tous les utilisateurs :
   `x' UNION SELECT id, username, password_hash FROM users -- `
2. **Commit vulnérable, pipeline bloqué (3 min).** Dans `app/notes.py`, remplacer la requête de `search_notes` par
   ```python
   return query(f"SELECT id, title, body FROM notes WHERE title ILIKE '%{term}%'")
   ```
   puis `scripts/ci.sh sast` et `scripts/ci.sh gate statique` : livraison bloquée, avec le fichier et la ligne.
3. **Correction, livraison autorisée (1 min).** `git checkout app/notes.py`, relancer les deux commandes.
4. **Image non signée refusée (2 min).** Préproduction démarrée :
   ```bash
   export KUBECONFIG=$PWD/.staging/kubeconfig
   kubectl -n staging run pirate --image=nginx:1.27 --dry-run=server
   ```
   Kyverno ou Pod Security refuse. Les réponses complètes sont dans `docs/preuves/admission.txt`.
5. **Efficacité (2 min).** `python demo/efficacite.py` : dix failles injectées une par une. Ouvrir ensuite
   `reports/tableau-de-bord.html`.

Plan B sans réseau : montrer `docs/preuves/` et les tableaux de bord enregistrés.

Attention : de nouvelles CVE paraissent chaque semaine. Rejouer la chaîne quelques jours avant la soutenance et
mettre à jour l'image de base ou les dépendances si le gate bloque. C'est le comportement attendu.
