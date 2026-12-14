# Process Git : un cycle par chantier

> Les branches existent déjà (créées depuis le `main` purgé). À chaque cycle, on s'y place et on la met à jour avec `main`.

## Les 3 règles

1. **Toujours passer par une PR** pour aller dans `main`, jamais de `git push` direct sur `main`. L'énoncé l'exige, et c'est là que B relit.
2. **Sur une branche Cx, ne jamais committer `suivi.md`.** Ajouter les fichiers un par un (`git add app/config.py …`), jamais `git commit -a`.
3. **Mettre `suivi.md` de côté (`stash`) avant de changer de branche ou de rebaser.** Git refuse de changer de branche ou de rebaser tant qu'un fichier suivi est modifié.

## Un cycle

**1. Démarrer le chantier**
```bash
git stash
git switch main && git pull
git switch fix/c1-secrets-management
git rebase main
git stash pop
```
- `stash` : met de côté mes modifications non committées (`suivi.md`), le temps de changer de branche.
- `pull` : récupère le `main` de GitHub, avec les PR déjà fusionnées (les miennes et celles de B).
- `switch` : se place sur la branche du chantier, déjà créée.
- `rebase main` : rejoue les commits de ma branche au-dessus du `main` à jour. Ma branche contient alors tout ce qui a été fusionné entre-temps.
- `stash pop` : récupère les modifications mises de côté.

**2. Travailler, puis fusionner le code**
```bash
git add <fichiers du chantier>
git commit -m "fix(secrets): ..."
git push -u origin fix/c1-secrets-management
gh pr create --base main --title "..." --body "..."
# relecture par B, puis :
gh pr merge --merge
```
- `push -u` : envoie la branche sur GitHub et la relie à la branche distante.
- `pr merge --merge` : garde mes commits tels quels, mon nom apparaît dans l'historique.
- Les branches sont gardées après la fusion (pas de `--delete-branch`) : elles restent visibles sur GitHub comme trace du travail.
- Si la branche a déjà été poussée **puis** rebasée : `git push --force-with-lease`, car le rebase a changé les identifiants de ses commits.

**3. Fusionner le suivi** (même schéma, sur `docs/decisions`)
```bash
git stash
git switch main && git pull
git switch docs/decisions
git rebase main
git stash pop
git add docs/tmp/suivi.md
git commit -m "docs: suivi C1"
git push -u origin docs/decisions
gh pr create --base main --title "..." --body "..."
gh pr merge --merge
```
- `docs/decisions` resservira au prochain cycle : le `rebase main` de début de cycle la remet à jour.
- Après une fusion, ses anciens commits sont déjà dans `main` : le `rebase` ne fait que l'avancer jusqu'à `main`, sans réécrire ses commits. Un `push` normal suffit alors.

**4. Chantier suivant** : retour à l'étape 1.

## Ordre des chantiers

- C1 d'abord.
- C2 : après la fusion de C3 par B (nouvelles dépendances), pour garder `pytest` vert.
- C6 : après la fusion de l'export Trivy de B.
- `DECISIONS.md` : à la fin, sur `docs/decisions`.
