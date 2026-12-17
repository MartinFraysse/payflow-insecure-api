# Suivi du projet payflow (membre A)

> Ce qu'on a fait, dans l'ordre, avec les commandes utiles et leur raison.
> Pas de commandes d'installation ni de déplacement.
> **Ne jamais écrire la valeur d'un secret ici**, même faux ou révoqué.
>
> **État :** ✅ Fait · 🔄 En cours · ⬜ À faire · ❌ Abandonné
> **DECISIONS :** `§N` = à reporter dans la section N de `DECISIONS.md` · `—` = rien à reporter (utile pour l'oral seulement)

## Vue d'ensemble

| Section | Branche | Qui | État |
|---|---|---|---|
| 0. Mise en place | `main` | A | ✅ |
| 1. Purge de l'historique | `main` (directement) | A | ✅ |
| 2. C1 Secrets | `fix/c1-secrets-management` | A | ✅ |
| 3. Preuve TruffleHog live | `test/c1-live-secret-proof` | A | ✅ |
| 4. C2 SAST | `fix/c2-sast-semgrep` | A | ✅ |
| 5. C3 Dépendances | `fix/c3-sca-dependencies` | B | ✅ |
| 6. C4 Docker | `fix/c4-docker-hardening` | B | ✅ |
| 7. C5 IaC | `fix/c5-iac-checkov` | B (relu par A) | ✅ |
| 8. C6 Priorisation | `feat/c6-triage-prioritization` | A | ✅ |
| 9. DECISIONS.md et rendu | `docs/decisions` | A + B | 🔄 |

Sections de `DECISIONS.md` : §1 Secrets (A) · §2 Faux positif SAST (A) · §3 CVE transitive (B) · §4 Docker avant/après (B) · §5 Triage réel/mock (A).

## Registre des outils

| Outil | Rôle | Chantier | Version | Installé |
|---|---|---|---|---|
| Gitleaks | Détecte les secrets par motifs (regex + entropie), dans le code et tout l'historique Git | C1 | 8.30.1 | ✅ |
| TruffleHog | Détecte les secrets **et teste s'ils sont actifs** (`Verified`) auprès du service | C1 | 3.100.1 | ✅ |
| git-filter-repo | Réécrit tout l'historique Git (supprimer un fichier, remplacer du texte dans chaque commit) | C1 | 2.47.0 | ✅ |
| Semgrep | SAST : analyse le code source à la recherche de failles (Source → Sink) | C2 | — | ⬜ |
| Trivy | SCA (dépendances) et scan d'image Docker, contre une base de CVE | C3, C4 | — | ⬜ |
| Docker | Construire et inspecter l'image | C4 | — | ⬜ |
| Checkov | Analyse statique de l'IaC (Terraform, Kubernetes) | C5 | 3.4.15 (Docker, même version que la CI) | ✅ |
| Terraform | `validate` et `fmt` : vérifier que le code Terraform est cohérent et bien formaté (sans contacter GCP) | C5 | 1.9 (Docker) | ✅ |
| pytest | Tests unitaires : doivent rester verts après chaque correction | Tous | 8.0.0 (dans `.venv`) | ✅ |
| Python + uv | Python 3.12 (même version que la CI), installé avec `uv` dans un environnement virtuel `.venv/` (ignoré par Git) | Tous | 3.12.16 | ✅ |

---

## 0. Mise en place (`main`)

| # | Étape | État | DECISIONS |
|---|---|---|---|
| 0.1 | Cloner le fork | ✅ | — |
| 0.2 | Créer une branche par chantier | ❌ | — |
| 0.3 | Supprimer ces branches avant la purge | ✅ | — |

**0.1** Fork `MartinFraysse/payflow-insecure-api`, 5 commits d'origine, **non purgés** : le `.env` ajouté au commit `2a17b1d` et supprimé au commit `936bd97` reste lisible dans l'historique.

**0.2** Branches créées trop tôt, avant la purge : elles partaient d'un commit que la purge va remplacer.

**0.3**
```bash
git branch -D fix/c1-secrets-management   # (idem pour les 7 autres)
```
- Supprime la branche locale, même non fusionnée (`-D`).
- Pourquoi : aucune n'avait de commit ni n'était sur GitHub, donc rien de perdu. On les recrée après la purge (étape 1.7), à partir du nouveau `main`.

---

## 1. Purge de l'historique (sur `main`)

> Faite par A seul, directement sur `main`, avant tout autre travail : elle réécrit tous les commits.

| # | Étape | État | DECISIONS |
|---|---|---|---|
| 1.1 | Inventaire des secrets (code actif + historique) | ✅ | §1 |
| 1.2 | Scan Gitleaks et TruffleHog **avant** purge | ✅ | §1 |
| 1.3 | Purge avec `git-filter-repo` (dans un clone neuf) | ✅ | §1 |
| 1.4 | Vérification : `.env` absent, scans **après** purge | ✅ | §1 |
| 1.5 | Force-push de `main` sur GitHub | ✅ | — |
| 1.6 | Prévenir B (« c'est poussé », il re-clone) | ✅ | — |
| 1.7 | Préparer le dossier de travail (dossier purgé, suivi de `origin/main`) | ✅ | — |

**1.1 Inventaire, fait à la main avant les scanners** (pour savoir ce qu'ils doivent trouver)

```bash
git log --all --oneline -- .env
```
- Liste tous les commits, sur toutes les branches, qui ont touché `.env`.
- Résultat : ajouté au commit `2a17b1d`, supprimé au commit `936bd97`. **Le `git rm` ne l'a pas effacé** : il est toujours lisible dans `2a17b1d`.

- **Pourquoi chercher `.env` :** trois indices (l'énoncé, le message du commit `936bd97` « remove .env file », `.env` ajouté après coup au `.gitignore`). Sans indice, on lance d'abord les scanners, puis la commande suivante.

```bash
git log --all --diff-filter=D --name-only --oneline
```
- Liste tous les fichiers **supprimés** au fil de l'historique (`D` = *deleted*). On y cherche les noms sensibles (`.env`, `*.pem`, `id_rsa`, `credentials.json`…). Complète les scanners, qui ne sont pas exhaustifs.

```bash
git show 2a17b1d:.env
```
- Affiche le fichier tel qu'il était dans ce commit : la preuve que n'importe qui ayant cloné le dépôt peut le lire.

```bash
grep -rnE "(_KEY|_SECRET|TOKEN|PASSWORD)\s*=" app tests infra Dockerfile
```
- Cherche les affectations qui ressemblent à des secrets dans le code actif.

| Où | Secret | Que faire |
|---|---|---|
| `.env` (historique seulement) | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | Purger |
| `.env` (historique seulement) | `STRIPE_STAGING_SECRET` | Purger |
| `.env` (historique seulement) | Clé Anthropic factice `sk-ant-api03-…` | Purger |
| `.env` (historique seulement) | `DATABASE_URL` (mot de passe dans l'URL) | Purger |
| `app/config.py` (actif + historique depuis `5ec73e6`) | `JWT_SIGNING_KEY`, `STRIPE_WEBHOOK_SECRET` | Purger de l'historique **et** passer en `os.getenv` (C1) |
| `tests/test_api.py` | `TEST_WEBHOOK_SIGNATURE_KEY` (`sk_test_…`, factice) | **Garder** : faux positif, allowlist `.gitleaks.toml` (C1) |

**À retenir pour l'oral :** dans la vraie vie, on **révoque d'abord**, on purge ensuite. La purge n'efface pas les copies déjà faites (clones, forks, caches GitHub) : seule la révocation rend le secret inutilisable. Ici les secrets sont factices, la révocation est donc fictive.

**1.2 Scans avant purge**

```bash
gitleaks git -v --redact --report-path docs/tmp/gitleaks_avant.json .
```
- `git` : analyse chaque commit de l'historique (≠ `gitleaks dir`, qui ne lit que les fichiers actuels).
- `-v` : détail de chaque fuite. `--redact` : masque les valeurs. `--report-path` : preuve « avant » gardée hors du dépôt.
- **Résultat : 5 commits analysés, 5 fuites.**

| Fichier | Secret | Règle Gitleaks | Commit |
|---|---|---|---|
| `app/config.py` l.8 | `JWT_SIGNING_KEY` | `generic-api-key` | `5ec73e6` |
| `app/config.py` l.9 | `STRIPE_WEBHOOK_SECRET` | `generic-api-key` | `5ec73e6` |
| `.env` l.4 | `STRIPE_STAGING_SECRET` | `stripe-access-token` | `2a17b1d` |
| `.env` l.6 | Clé Anthropic factice | `anthropic-api-key` | `2a17b1d` |
| `tests/test_api.py` l.10 | Clé de test factice | `stripe-access-token` | `5ec73e6` |

**Ce que Gitleaks n'a pas vu (3 secrets de l'inventaire) :**
- Les deux clés AWS : ce sont les clés d'exemple de la documentation AWS (elles finissent par `EXAMPLE`). Gitleaks les ignore volontairement pour éviter le bruit.
- `DATABASE_URL` : aucune de ses règles ne vise un mot de passe dans une URL de base de données, et le nom de la variable ne contient ni `key`, ni `secret`, ni `token`.
- **Leçon pour l'oral :** un scanner par motifs n'est pas exhaustif. On combine donc deux scanners avec un inventaire manuel, et la purge vise **tout** `.env`, pas seulement les lignes signalées.

```bash
trufflehog git file://.
```
- `git file://.` : analyse tout l'historique du dépôt local.
- Sans `--only-verified` : affiche aussi les secrets non confirmés (voulu ici, nos secrets sont faux).
- (Le paquet AUR ajoute déjà `--no-update` tout seul : le répéter donne une erreur.)
- **Résultat : 0 verified, 2 unverified.**

| Fichier | Secret | Détecteur | Statut |
|---|---|---|---|
| `.env` l.6 | Clé Anthropic factice | Anthropic | `unverified` : l'API Anthropic refuse la clé |
| `.env` l.7 | `DATABASE_URL` (utilisateur + mot de passe) | Postgres | `unverified` : `i/o timeout`, l'IP `10.0.12.45` est privée et injoignable |

**Lecture croisée des deux scanners :**
- TruffleHog trouve `DATABASE_URL`, que Gitleaks avait raté (il a un détecteur Postgres).
- Il ne signale pas les secrets de `config.py` : il n'a pas de règle générique, il lui faut un format de service connu.
- Ni l'un ni l'autre ne signale les clés AWS : ce sont les clés d'exemple publiques de la documentation AWS.
- `unverified` ne veut pas dire « sans danger » : le timeout Postgres montre seulement que la base n'était pas joignable **depuis ma machine**. Depuis le réseau interne, ce mot de passe marcherait peut-être.

**1.3 Purge**

Trois cas de secrets, trois traitements :

| Cas | Fichier | Traitement |
|---|---|---|
| Fichier inutile | `.env` (AWS, Stripe, Anthropic, `DATABASE_URL`) | Supprimé de tous les commits |
| Fichier nécessaire | `app/config.py` (`JWT_SIGNING_KEY`, `STRIPE_WEBHOOK_SECRET`) | Fichier gardé, **valeurs** remplacées par `***REMOVED***` dans tous les commits |
| Faux positif | `tests/test_api.py` (clé de test factice) | Rien : allowlist `.gitleaks.toml` en C1 |

```bash
git clone https://github.com/MartinFraysse/payflow-insecure-api ../payflow-purge
```
- Copie neuve depuis GitHub, avec tout l'historique. `filter-repo` refuse de réécrire un dépôt déjà manipulé (protection contre la perte de travail local) ; l'ancien dossier reste intact en secours.

```bash
grep -oE '(pf_live_sec|whsec)_[A-Za-z0-9]+' ../payflow-purge/app/config.py > ../tmp/secrets_a_purger.txt
```
- Extrait les 2 valeurs secrètes de `config.py` (`-o` : seulement le texte trouvé, `-E` : regex étendue) dans un fichier **hors du dépôt**. C'est la liste des textes à effacer pour `filter-repo`. Copie exacte : pas de risque de faute de frappe.
- **Fichier gardé volontairement** pour le montrer au prof si besoin : acceptable parce que les secrets sont factices et que le fichier est **hors du dépôt**. Avec de vrais secrets, on le supprimerait juste après la purge.

```bash
git filter-repo --invert-paths --path .env --replace-text ../tmp/secrets_a_purger.txt
```
- `--path .env --invert-paths` : garde tout **sauf** `.env`, dans chaque commit.
- `--replace-text` : remplace chaque texte de la liste par `***REMOVED***`, dans chaque commit.
- Retire le remote `origin` exprès, pour éviter de pousser par erreur un historique réécrit.
- **Résultat : 5 commits → 4.**

| Avant | Après | Pourquoi |
|---|---|---|
| `5320735` scaffold | `5320735` | Inchangé : antérieur à `.env`, même contenu donc même identifiant |
| `2a17b1d` ajout de `.env` | **disparu** | Ne contenait que `.env` : devenu vide, donc supprimé |
| `936bd97` suppression de `.env` | `3b134a8` | Garde sa modification de `.gitignore` |
| `5ec73e6` transactions + tests | `d7529d3` | Secrets de `config.py` remplacés |
| `0f2413f` Dockerfile, IaC | `02fc26a` | Nouveau parent, donc nouvel identifiant |

- **Pourquoi tous les identifiants changent :** l'identifiant d'un commit est un hash de son contenu **et** de son parent. Modifier un commit change son hash, donc celui de tous les commits qui suivent.
- **Pourquoi `git rm` ne suffisait pas :** il ajoute un commit sans le fichier, mais les anciens commits le contiennent toujours (`git show 2a17b1d:.env` l'affichait).

**1.4 Vérifications après purge** (dans `payflow-purge/`, **avant** de pousser)

```bash
git log --all --oneline -- .env
```
- Liste les commits qui ont touché `.env`. **Résultat : aucun.**

```bash
gitleaks git -v --redact --report-path docs/tmp/gitleaks_apres.json .
```
- **Résultat : 4 commits, 1 fuite** : la clé de test factice de `tests/test_api.py` (`stripe-access-token`), traitée en C1 par l'allowlist.

```bash
trufflehog git file://.
```
- **Résultat : 0 verified, 0 unverified.**

| Scanner | Avant purge | Après purge |
|---|---|---|
| Gitleaks | 5 fuites (5 commits) | 1 fuite, le faux positif (4 commits) |
| TruffleHog | 0 verified, 2 unverified | 0 verified, 0 unverified |

**1.5 Force-push**

```bash
git remote add origin https://github.com/MartinFraysse/payflow-insecure-api
```
- Remet le lien vers GitHub, retiré exprès par `filter-repo`.

```bash
git ls-remote origin main
```
- Demande à GitHub l'identifiant complet de `main`, sans rien télécharger. Résultat : `0f2413f3bf56…`, donc personne n'a poussé entre-temps.

```bash
git push --force-with-lease=main:0f2413f3bf56eef0359a6a1c1d68d2db362a604f origin main
```
- **Forcer :** notre historique **remplace** l'ancien au lieu de le prolonger. Un push normal serait refusé.
- **`--force-with-lease`** : remplace `main` seulement s'il pointe encore sur ce commit. Si B avait poussé, échec au lieu d'écraser son travail (≠ `--force`, qui écrase sans vérifier).
- Identifiant **complet** obligatoire : l'abrégé `0f2413f` donne `cannot parse expected object name`, car Git cherche à le compléter dans le dépôt local, où ce commit n'existe plus.
- **Résultat :** `+ 0f2413f...02fc26a main -> main (forced update)`. GitHub pointe maintenant sur l'historique purgé.

**Limite de la purge (oral) :** GitHub peut garder les anciens commits en cache, accessibles par leur identifiant. Les clones et forks faits avant contiennent toujours les secrets. **D'où : révoquer d'abord, purger ensuite.**

**1.6** B prévenu : il re-clone le dépôt et ne réutilise pas son ancienne copie, qui contient l'ancien historique.

**1.7 Dossier de travail**
- On travaille désormais dans `payflow-purge/`. L'ancien dossier `payflow-insecure-api/` garde l'ancien historique, avec les secrets : **ne jamais pousser depuis lui**.
- Les branches de chantier ont été recréées depuis le `main` purgé (`02fc26a`).

```bash
git branch -u origin/main main
```
- Relie le `main` local au `main` de GitHub (`-u` = *upstream*). `filter-repo` avait coupé ce lien en retirant `origin` ; sans lui, `git pull` ne sait pas d'où tirer et `git status` ne dit plus si on est en avance ou en retard.
- Vérification avec `git branch -vv` : la ligne `main` affiche `[origin/main]`.

---

## 2. C1 Secrets : `fix/c1-secrets-management`

| # | Étape | État | DECISIONS |
|---|---|---|---|
| 2.1 | `app/config.py` : secrets en `os.getenv` | ✅ | — |
| 2.2 | `.gitleaks.toml` : allowlist limitée à la clé factice de `tests/test_api.py` | ✅ | §1 |
| 2.3 | Workflow `gitleaks.yml` (`fetch-depth: 0`) | ✅ | — |
| 2.4 | Workflow `trufflehog.yml` (`--only-verified --fail`) | ✅ | — |
| 2.5 | `pytest` vert en local + 3 workflows verts sur GitHub | ✅ | — |
| 2.6 | PR, relecture par B, fusion | ✅ | — |

**2.1 Secrets en variables d'environnement**

- **Pourquoi :** un secret écrit dans le code est copié dans chaque clone, fork, image et sauvegarde ; il reste dans l'historique ; le changer oblige à modifier le code ; c'est la même valeur en dev et en prod. On sépare donc le code de la configuration (*Twelve-Factor App*) : le code dit « j'ai besoin de `JWT_SIGNING_KEY` », et la plateforme fournit la valeur au démarrage.
- `os.getenv("NOM")` lit la variable d'environnement `NOM`, et renvoie `None` si elle n'existe pas.
- **Pas de valeur par défaut** : elle serait un secret écrit dans le code.
- **Pas de plantage si la variable manque** : aucun code n'utilise encore ces secrets, et un plantage à l'import casserait `pytest` en CI (règle d'or : `tests.yml` vert). En production, on préférerait refuser de démarrer sans clé.

```bash
grep -nE "(_KEY|_SECRET)\s*=" app/config.py
```
- Vérifie qu'il ne reste aucune valeur en dur. Résultat : 2 lignes, toutes les deux en `os.getenv(...)`.

```bash
PAYFLOW_DB_PATH=/tmp/payflow_test.db pytest -v
```
- `NOM=valeur commande` définit la variable **pour cette commande seulement**. Résultat : **6 passed**.

Commit `6451d7b` : `fix(secrets): lecture des secrets dans les variables d'environnement`.

**2.2 Allowlist Gitleaks (`.gitleaks.toml`)**

- **Pourquoi :** après la purge, Gitleaks signale encore la fausse clé `sk_test_…` de `tests/test_api.py` (forme d'une clé Stripe, mais factice : faux positif). Sans exception, `gitleaks.yml` resterait rouge en permanence, et une alerte permanente finit ignorée.
- **Options écartées :** supprimer la clé (casse le test), désactiver la règle Stripe (plus aucune vraie clé Stripe détectée), ignorer tout le fichier (angle mort). **Choix : cette clé, dans ce fichier seulement.**

| Ligne | Rôle |
|---|---|
| `[extend] useDefault = true` | Garde les règles par défaut et **ajoute** l'exception (sans elle, le fichier remplacerait toutes les règles) |
| `[[allowlists]]` | Syntaxe actuelle (Gitleaks 8.30) de l'ancien `[allowlist]` |
| `paths = ['''^tests/test_api\.py$''']` | Ce fichier exactement (`^` début, `$` fin, `\.` vrai point) |
| `stopwords = ["PayFlowUnitTestMockKey"]` | Ignore un secret qui contient ce marqueur. Pas la clé entière : sinon Gitleaks la détecterait dans `.gitleaks.toml` lui-même |
| `condition = "AND"` | Fichier **ET** marqueur. Par défaut `OR` : un seul suffirait, et tout le fichier deviendrait un angle mort |

```bash
gitleaks git -v --redact .
```
- Résultat : **8 commits, `no leaks found`** (avant : 1 fuite).

```bash
grep "TEST_WEBHOOK_SIGNATURE_KEY =" tests/test_api.py > autre.py && gitleaks dir --redact -v . ; rm autre.py
```
- Preuve que l'exception est **stricte** : même clé copiée dans `autre.py`, toujours détectée (`stripe-access-token`, `autre.py` l.1). `gitleaks dir` scanne les fichiers présents, même non committés.

Commit `afd2456` : `fix(secrets): allowlist Gitleaks limitée à la clé factice des tests`.

**2.3 Workflow `.github/workflows/gitleaks.yml`**

- **Pourquoi :** lancer Gitleaks **automatiquement** à chaque push et à chaque PR (*Shift Left*). Un secret committé fait passer le workflow au rouge, avant d'arriver dans `main`.
- **Choix : le binaire plutôt que `gitleaks/gitleaks-action`**, parce que sur un push l'action ne scanne que les nouveaux commits. Avec le binaire : tout l'historique à chaque fois, même version et même commande qu'en local.

| Partie | Rôle |
|---|---|
| `push: ["**"]` / `pull_request: [main]` | Toutes les branches, et chaque PR vers `main` |
| `workflow_dispatch` | Bouton « Run workflow » (démo à l'oral) |
| `permissions: contents: read` | Lecture seule : moindre privilège |
| **`fetch-depth: 0`** | Par défaut, `checkout` ne récupère que le dernier commit (`1`). `0` = tout l'historique : sinon un secret ajouté puis supprimé (le `.env`) passerait inaperçu |
| `curl` + **`sha256sum -c`** | Télécharge Gitleaks 8.30.1 et vérifie son empreinte officielle : un binaire remplacé (attaque *supply chain*) arrête le workflow |
| `gitleaks git --redact -v` | Même commande qu'en local, `.gitleaks.toml` lu automatiquement |
| **`--exit-code 1`** | Une fuite → code 1 → workflow rouge : c'est ce qui **bloque** |

```bash
python -c "import yaml; yaml.safe_load(open('.github/workflows/gitleaks.yml')); print('YAML OK')"
```
- Vérifie que le YAML est valide (sensible à l'indentation) avant de pousser. Résultat : `YAML OK`.

Commit `764fcbe` : `ci(secrets): workflow Gitleaks sur tout l'historique`.

**2.4 Workflow `.github/workflows/trufflehog.yml`**

- **Pourquoi un 2ᵉ scanner :** Gitleaks = « ça **ressemble** à un secret ? » (bloque tout, même faux) ; TruffleHog `--only-verified` = « ce secret **fonctionne** ? » (bloque seulement les secrets actifs = urgence à révoquer). Ils ne détectent pas les mêmes choses (`DATABASE_URL` vu seulement par TruffleHog).
- **Piège de l'énoncé :** il demande `extra_args: --only-verified --fail`, mais l'action ajoute **déjà** `--fail` (`... --fail --no-update --github-actions ${ARGS}` dans son `action.yml`). Le répéter fait planter TruffleHog : `flag 'fail' cannot be repeated` (vérifié en local avec `trufflehog git file://. --only-verified --fail --fail`). On met donc seulement `--only-verified` : le `--fail` demandé est bien là, apporté par l'action.

| Partie | Rôle |
|---|---|
| `actions/checkout@v4` | Télécharge **le dépôt** dans la machine vide de GitHub (≈ `git clone`). Première étape : le code avant le scanner |
| `fetch-depth: 0` | Tout l'historique : l'action compare deux commits et doit trouver ceux qui sont entre les deux |
| `trufflesecurity/trufflehog@main` | Action officielle : lance TruffleHog dans un conteneur Docker |
| `version: "3.100.1"` | Fige la version (sinon `latest`, qui change) : mêmes résultats qu'en local |
| `--only-verified` | Ne bloque que les secrets confirmés actifs |
| `--fail` (par l'action) | Secret vérifié → code 183 → workflow rouge |

Commits scannés : 1ᵉʳ push d'une branche = tout son historique ; push suivant = nouveaux commits ; PR = commits de la PR ; lancement manuel = tout l'historique.

Commit `16755fb` : `ci(secrets): workflow TruffleHog sur les secrets vérifiés`.

**2.5 Push et CI**

```bash
git push -u origin fix/c1-secrets-management
gh run list --branch fix/c1-secrets-management
```
- Le push déclenche les 3 workflows de la branche. `gh run list` affiche leur statut (✓ vert, `*` en cours, X rouge).
- **Résultat : 3/3 verts.** Gitleaks : `gitleaks.tar.gz: OK` (empreinte vérifiée), **11 commits, no leaks found**. TruffleHog : image `3.100.1`, **0 verified, 0 unverified** (premier push de la branche : tout l'historique scanné). pytest : vert.
- `gh run view <id> --log` : lire le journal complet d'un workflow (preuve que le scan a vraiment tourné, pas seulement « vert »).

**2.6 PR et fusion**

```bash
gh pr create --base main --title "..." --body "..."
gh pr merge --merge
```
- **PR #2** fusionnée dans `main`. `--merge` garde les 4 commits de C1 tels quels dans l'historique (mon nom apparaît).

---

## 3. Preuve TruffleHog live : `test/c1-live-secret-proof`

> Branche jetable : la PR est fermée sans être fusionnée.

| # | Étape | État | DECISIONS |
|---|---|---|---|
| 3.1 | Créer un secret temporaire sans privilège (PAT GitHub, après échec Discord) | ✅ | §1 |
| 3.2 | Détection en `Verified` par TruffleHog (capture + heure) | ✅ | §1 |
| 3.3 | Révocation immédiate (heure) | ✅ | §1 |
| 3.4 | Nouveau scan : retour à `0 verified` | ✅ | §1 |
| 3.5 | Nettoyage : commit de test retiré (`git reset --hard main`), jamais poussé | ✅ | — |

**3.1 Choix du secret**
- **Essai 1 : webhook Discord** (recommandé par l'énoncé). ~10 webhooks créés : **jamais détectés**, ni `verified` ni `unverified`.
- **Cause** (code source du détecteur TruffleHog `discordwebhook`) : le motif n'accepte que `[0-9a-zA-Z-]{68}` dans le token, alors que les tokens Discord actuels contiennent des `_`. → **Même TruffleHog n'est pas exhaustif.** Tous les webhooks créés ont été supprimés.
- **Essai 2 : PAT GitHub fine-grained sans permission** (prévu par l'énoncé). Il ne donne accès à rien, sauf à confirmer qu'il existe. Testé **en local uniquement** : la *Push Protection* de GitHub bloquerait le push du token (autre couche de défense).
- Mis dans `live_secret_proof.txt`, committé **en local** (`bdea7b7`), jamais poussé.

**3.2 Détection**

```bash
trufflehog git file://. --only-verified --json | sed -E 's/(ghp|github_pat)_[A-Za-z0-9_]+/\1_MASQUE/g' > docs/tmp/preuve_live_1_verified.json
```
- `--json` : un résultat par ligne (détecteur, `Verified`, commit, fichier, heure, compte). `sed` masque le token **avant** l'écriture : le vrai token n'est jamais enregistré. (Premier essai : `sed` ne visait que `ghp_`, or le token était `github_pat_` → resté en clair, refait aussitôt.)
- **Résultat (23:49) : `verified_secrets: 1`**, détecteur `Github`, `Verified: true`, fichier `live_secret_proof.txt`, commit `bdea7b7`.

```bash
grep -cE '(ghp|github_pat)_[A-Za-z0-9_]{20,}' docs/tmp/preuve_live_1_verified.json
```
- Vérifie qu'aucun token réel ne reste dans la preuve. Résultat : `0`.
- Capture : `docs/tmp/preuve_live_verified.png` (scan de **23:50:26**, `✅ Found verified result`, token et email masqués).

**3.3 Révocation**
- Token supprimé sur GitHub (Settings → Developer settings → Fine-grained tokens → Delete), **entre 23:50:27 et 23:51:26**, environ 1 min après la détection.
- Capture : `docs/tmp/preuve_live_revocation.png` (« No fine-grained tokens created »).

**3.4 Retour à 0**

```bash
trufflehog git file://. --only-verified --json 2> docs/tmp/preuve_live_2_apres_revocation.log
grep -o '"verified_secrets":[0-9]*' docs/tmp/preuve_live_2_apres_revocation.log
```
- Même scan, avec le commit `bdea7b7` toujours présent. Le résumé est écrit sur la sortie d'erreur, d'où `2>`. **Résultat (23:51:26) : `"verified_secrets":0`.** Le secret est encore dans l'historique local, mais il est mort : c'est la **révocation** qui le neutralise.

**3.5 Nettoyage**

```bash
git reset --hard main
```
- Ramène la branche sur `main` et supprime le commit de test (jamais poussé). Les fichiers de preuve, non suivis par Git, restent en place. ⚠️ `--hard` efface aussi les modifications non committées des fichiers suivis (ici le suivi, réécrit ensuite).

**Preuves versionnées** : les 4 fichiers `docs/tmp/preuve_live_*` (token masqué, vérifiés avec `gitleaks dir --redact -v docs/tmp` → `no leaks found`) sont committés sur la branche dédiée → **PR #4** fusionnée, CI verte.

---

## 4. C2 SAST : `fix/c2-sast-semgrep`

> À rebaser sur `main` après la fusion de C3, avant de modifier `app/main.py`.

| # | Étape | État | DECISIONS |
|---|---|---|---|
| 4.1 | Rebase sur `main` après la fusion de C3 | ✅ | — |
| 4.2 | Scan Semgrep initial (alertes + ID des règles) | ✅ | §2 |
| 4.3 | Corriger l'injection SQL | ✅ | — |
| 4.4 | Corriger l'injection de commande | ✅ | — |
| 4.5 | Corriger la désérialisation YAML | ✅ | — |
| 4.6 | Faux positif : `# nosemgrep` justifié | ✅ | §2 |
| 4.7 | Workflow `semgrep.yml` (SARIF + `--error`) | ✅ | — |
| 4.8 | `pytest` vert en local | ✅ | — |
| 4.9 | PR #10, fusion | ✅ | — |
| 4.10 | Fermer l'alerte MD5 dans Security → Code scanning (Won't fix) | ✅ | — |
| 4.11 | `DECISIONS.md` §2 (faux positif) | ✅ | §2 |

**4.1 Mise à jour de la branche**

```bash
git switch main && git pull
git switch fix/c2-sast-semgrep
git rebase main
```
- La branche était restée sur le premier commit après la purge (`02fc26a`), sans commit propre : le rebase l'avance simplement jusqu'à `main` (C1, C3, C4, C5 inclus).

**4.2 Scan initial**

```bash
PAYFLOW_DB_PATH=/tmp/payflow_test.db pytest -q
```
- Référence **avant** de toucher au code : **6 passed**. La variable donne aux tests leur propre base (sinon `/tmp/payflow.db`, partagée avec l'app lancée à la main : des essais manuels pourraient fausser les tests).

```bash
docker run --rm -v "$PWD:/src" -w /src semgrep/semgrep:1.188.0 semgrep scan --config p/default --config p/python --metrics off app/ | tee /tmp/c2-avant.txt
```
- Version fixée, aucune statistique envoyée (`--metrics off`).
- **Deux jeux de règles combinés** : `p/python` seul ne voit pas l'injection SQL, `p/default` seul ne voit pas MD5.
- Résultat : **5 alertes sur 4 lignes** de `app/main.py`.

| Ligne | Règle Semgrep | Verdict |
|:-:|---|---|
| 28 | `python.lang.security.audit.formatted-sql-query.formatted-sql-query` + `python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query` | Vraie faille : injection SQL |
| 40 | `python.lang.security.audit.subprocess-shell-true.subprocess-shell-true` | Vraie faille : injection de commande |
| 47 | `python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load` | Vraie faille : désérialisation YAML |
| 72 | `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5` | **Faux positif** (ETag de cache, voir 4.6) |

**Source → Sink :** une faille = une donnée de l'utilisateur (source) qui atteint une fonction dangereuse (sink) sans filtre (sanitizer).

**4.3 Injection SQL (`GET /transactions/{merchant_id}`)** — commit `b04c529`
- Source : `merchant_id` (URL). Sink : `cursor.execute`. Pas de sanitizer : la f-string colle le texte dans la requête.
- Attaque : `x' OR '1'='1` → la condition est toujours vraie → **3 transactions** (tous les marchands) au lieu de 0. Avec `UNION SELECT`, lecture d'autres tables (factures).
- Correction : requête paramétrée (`WHERE merchant_id = ?`, valeur passée à part dans `(merchant_id,)`). La base traite la valeur comme une donnée, jamais comme du SQL. Même modèle que `/invoices`, déjà sûr.

```bash
PAYFLOW_DB_PATH=/tmp/payflow_manual.db python -c "
from fastapi.testclient import TestClient
from app.main import app
c = TestClient(app)
for p in [\"M-1001\", \"x' OR '1'='1\"]:
    r = c.get('/transactions/' + p)
    print(p, '->', r.json()['count'], 'transactions')
"
```
- `TestClient` appelle l'API sans serveur. Avant : `M-1001 -> 2`, attaque `-> 3`. Après : attaque `-> 0`.
- Après correction : `pytest` 6 passed, Semgrep **3 alertes** (les 2 règles SQL ont disparu).

**4.4 Injection de commande (`GET /diagnostics/check-host`)** — commit `98fa956`
- Source : `host` (paramètre d'URL). Sink : `subprocess.check_output(..., shell=True)`. Pas de sanitizer.
- Attaque : `x; whoami` → le shell enchaîne une 2ᵉ commande → **exécution de code à distance** (RCE), la plus grave des trois.
- Correction, deux protections :
  - commande en **liste**, sans `shell=True` : `host` n'est qu'un argument, `;` `|` `$( )` ne sont plus interprétés ;
  - **liste blanche** `HOSTNAME_PATTERN` (lettres, chiffres, `.` et `-`, pas de `-` en premier) + `fullmatch`, sinon **400**. Défense en profondeur ; le `-` interdit en tête bloque l'**injection d'options** (`-n` lu comme une option par `echo`).
- Après : `x; whoami` → 400 ; `pytest` 6 passed ; Semgrep **2 alertes** (YAML, MD5).

**4.5 Désérialisation YAML (`POST /webhooks/parse-config`)** — commit `f3d2011`
- Source : `payload.config_yaml`. Sink : `yaml.load(..., Loader=yaml.Loader)`, le chargeur complet.
- Attaque : `!!python/object/apply:os.system ["touch /tmp/payflow_pwned"]` → **lire le YAML exécute la commande** (RCE). La route répond 400… mais le fichier est créé : le contrôle `isinstance(parsed, dict)` arrive **après** le chargement, donc trop tard. Variante : `user: !!python/object/apply:subprocess.check_output [[whoami]]` → 200 avec le résultat de la commande.
- Correction : `yaml.safe_load` (types simples seulement : texte, nombres, listes, dictionnaires) dans un `try` / `except yaml.YAMLError` → **400**. Sans le `try`, une balise interdite fait planter la route (500).
- Après : attaques → 400, aucun fichier créé ; `pytest` 6 passed ; Semgrep **1 alerte** (MD5).

```bash
PAYFLOW_DB_PATH=/tmp/payflow_manual.db python - <<'EOF'
...  # script de démo : 3 YAML envoyés à /webhooks/parse-config
EOF
```
- `python - <<'EOF'` : envoie un script à Python depuis le terminal.

**À retenir :** les 3 vraies failles ont la même cause, une donnée de l'utilisateur qui devient du **code** (SQL, shell, Python).

**4.6 Faux positif MD5 (`GET /invoices/{invoice_id}/etag`)** — commit `359df50`
- Règle : `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5` (WARNING). Semgrep repère le motif `hashlib.md5(...)`, pas son usage.
- Source : `invoice_id:amount:currency`, données publiques lues par une requête déjà paramétrée, aucun secret.
- Sink : un **ETag de cache HTTP** (le CDN demande « as-tu changé ? »), pas un mot de passe, une signature ni une preuve d'intégrité.
- Collision MD5 : au pire un cache périmé, et l'attaquant ne contrôle pas les valeurs en base → pas d'impact sécurité.
- Contrat : `test_invoice_cache_etag_format` impose le MD5 exact sur 32 caractères (SHA-256 = 64 → test et CDN cassés).
- Exception : commentaire de justification au-dessus + `# nosemgrep: <ID de la règle>` en fin de ligne. **L'ID est indispensable** : un `# nosemgrep` nu ferait taire toutes les règles sur la ligne.
- Résultat : Semgrep **0 alerte**, `pytest` 6 passed.
- Alternative pour l'oral : `hashlib.md5(..., usedforsecurity=False)` (Python ≥ 3.9) déclare l'usage non sécuritaire et n'est plus signalé (testé). Non retenue : le sujet demande un `# nosemgrep`.
- Le SARIF garde ce résultat, marqué `suppressions: inSource` : GitHub peut quand même l'afficher comme alerte ouverte (comme les exceptions Checkov) → 4.10.

**4.7 `semgrep.yml`** — commit `11f3c93`
- Même schéma que `checkov.yml` : push sur toutes les branches + PR vers `main`, moindre privilège, actions fixées par hash, SARIF envoyé avec `if: always()` (catégorie `semgrep`).
- Le job tourne dans l'image `semgrep/semgrep:1.188.0`, fixée par **digest** (`@sha256:6b97…`) : Docker n'utilise que le digest, le tag sert de repère de lecture.
- `--error` : code de sortie **1** dès qu'une alerte est trouvée → job rouge (équivalent de `exit-code: "1"` chez Trivy, `soft_fail: false` chez Checkov). Vérifié en local : **1** sur le code d'origine, **0** après correction.
- Scan limité à `app/` : `tests/` utilise MD5 exprès (contrat de l'ETag) et n'est pas déployé.
- `run: >` : YAML recolle les lignes en une seule commande (attention aux lignes en double).
- Premier push avec `git push -u origin fix/c2-sast-semgrep` → **7 workflows verts**. Security : 1 alerte ouverte, le MD5 (n° 8), traitée en 4.10.

```bash
docker run --rm -v "$PWD:/src" -w /src semgrep/semgrep:1.188.0 semgrep scan --config p/default --config p/python --metrics off --error app/ > /dev/null; echo $?
```
- Preuve locale du blocage par le code de sortie.

**4.8** `pytest` relancé après chaque correction : **6 passed** à chaque fois (et `tests.yml` vert en CI).

**4.9** PR #10 ouverte avec `gh pr create --base main --head fix/c2-sast-semgrep`, puis fusionnée (`--merge`).

**4.10** Alerte #8 (MD5) fermée depuis GitHub : Security → Code scanning → l'alerte → Dismiss → **Won't fix**, avec la justification. Une alerte est commune à tout le dépôt : la fermer sur la branche suffit.

**4.11** `DECISIONS.md` §2 rédigé sur `docs/decisions` : règle, Source → Sink, contrat métier, traitement (`nosemgrep` ciblé), rappel des 3 vraies failles corrigées.

```bash
git stash
git switch docs/decisions
git stash pop
```
- Le suivi, modifié sur la branche C2, est emporté vers `docs/decisions` (règle : jamais commité sur une branche Cx). Pas de rebase : la doc ne dépend pas du code, donc un `git push` normal suffit (pas de `--force-with-lease`).

---

## 5. C3 Dépendances : `fix/c3-sca-dependencies` (B)

| # | Étape | État | DECISIONS |
|---|---|---|---|
| 5.1 | Scan Trivy initial + export `triage/trivy_initial_report.json` | ✅ | §3, §5 |
| 5.2 | Mise à jour de `requirements.txt` (directes + transitives) | ✅ | §3 |
| 5.3 | `.trivyignore` si une CVE non atteignable persiste | ❌ | — |
| 5.4 | Analyse directe / transitive + reachability | ✅ | §3 |
| 5.5 | Workflow `trivy-fs.yml` | ✅ | — |
| 5.6 | PR #6, relecture par A, fusion | ✅ | — |

**5.1 Export initial, avant toute correction**

```bash
docker run --rm -v ${PWD}:/src -v trivy-cache:/root/.cache/ aquasec/trivy:latest fs --scanners vuln --format json --output /src/triage/trivy_initial_report.json /src
```
- Trivy dans un conteneur, sans installation. `--scanners vuln` : dépendances seulement (les secrets relèvent de Gitleaks/TruffleHog).
- Résultat : **28 CVE** dans `requirements.txt` (12 HIGH, 13 MEDIUM, 3 LOW, 0 CRITICAL), toutes corrigeables.
- **Pourquoi d'abord :** après la mise à jour, ces failles disparaissent ; C6 a besoin de l'état initial. Commit séparé `cca90a7` pour le prouver dans l'historique.

**5.2 Mise à jour des dépendances**

| Paquet | Avant | Après |
|---|---|---|
| `fastapi` | 0.109.0 | 0.168.0 |
| `starlette` (transitive) | 0.35.1 | 1.10.0 (épinglée) |
| `uvicorn` | 0.27.0 | 0.56.0 |
| `jinja2` | 3.1.2 | 3.1.6 |
| `requests` | 2.31.0 | 2.34.2 |
| `urllib3` | 1.26.16 | 2.8.0 |
| `PyYAML` | 6.0.1 | 6.0.4 |
| `python-multipart` | 0.0.6 | 0.0.34 |
| `httpx` | 0.26.0 | 0.29.0 |
| `pytest` | 8.0.0 | 9.2.0 |

```bash
docker run --rm -v ${PWD}:/app -w /app python:3.12-slim sh -c "pip install -q -r requirements.txt && pytest -q"
```
- Tests dans Python 3.12, la version de la CI. Résultat : **6 passed**. Nouveau scan Trivy : **0 CVE**.

**5.3** Pas de `.trivyignore` : aucune CVE ne reste après la mise à jour.

**5.4 Reachability** : détail dans `DECISIONS.md` §3 (starlette CVE-2024-47874 non atteignable : aucun endpoint formulaire ; `requests` jamais importé).

**5.5 `trivy-fs.yml`** : un scan bloquant (SARIF, HIGH/CRITICAL corrigeables) et un export JSON complet en artifact pour C6. Actions fixées par hash (proposition de A, commit `f6df5c5`).

---

## 6. C4 Docker : `fix/c4-docker-hardening` (B)

| # | Étape | État | DECISIONS |
|---|---|---|---|
| 6.1 | Mesure de l'image d'origine (taille, UID, outils, CVE) | ✅ | §4 |
| 6.2 | `Dockerfile` multi-stage, distroless, non-root | ✅ | §4 |
| 6.3 | `.dockerignore` | ✅ | — |
| 6.4 | Mesure de l'image durcie | ✅ | §4 |
| 6.5 | Workflow `trivy-image.yml` | ✅ | — |
| 6.6 | PR #8, relecture par A, fusion | ✅ | — |

**6.1 Image d'origine**

```bash
docker build -t payflow:avant .
docker images payflow:avant
docker run --rm --entrypoint whoami payflow:avant
docker run --rm --entrypoint sh payflow:avant -c "which bash curl wget nc vim"
docker run --rm -v //var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/root/.cache/ aquasec/trivy:latest image --severity HIGH,CRITICAL --ignore-unfixed payflow:avant
```
- Résultat : **1,8 Go**, `root`, `bash`/`curl`/`wget`/`nc`/`vim` présents, **183 CVE** (OS : 167 HIGH + 1 CRITICAL, Python : 15 HIGH).
- La plupart des CVE OS viennent de `linux-libc-dev` (en-têtes du noyau, inutiles à l'exécution).
- `trivy image` voit `starlette` (transitive), que `trivy fs` ne voyait pas : il analyse ce qui est réellement installé.

**6.2 Dockerfile durci**
- Stage `builder` (`python:3.13-slim-trixie`) : `pip install --target=/deps`. Stage final `gcr.io/distroless/python3-debian13:nonroot` : copie de `/deps` et `app/` seulement, `USER 65532:65532`.
- **Pourquoi pas un venv :** ses liens pointent vers `/usr/local/bin/python3`, absent de Distroless.
- **Pourquoi debian13 :** essai en debian12 (Python 3.11) → 48 HIGH sur des paquets non reconstruits ; debian13 → 0. Builder aligné en 3.13.
- **UID numérique :** permet à Kubernetes de vérifier `runAsNonRoot`.

**6.3 `.dockerignore`** : exclut `.git/`, `.env`, `tests/`, `infra/`, `triage/`, `docs/` ; complété par A (`**/.env`, `**/*.db`…).

**6.4 Image durcie**

```bash
docker build -t payflow:apres .
docker run --rm --entrypoint sh payflow:apres
docker inspect --format "{{.Config.User}}" payflow:apres
docker run -d --name pf -p 8080:8000 payflow:apres ; curl http://localhost:8080/health
```
- Résultat : **147 Mo**, UID **65532**, `exec: "sh": executable file not found`, `/health` répond, **0 CVE** HIGH/CRITICAL.

**6.5 `trivy-image.yml`** : build + scan bloquant + SARIF ; smoke test ajouté par A (démarrage, UID ≠ 0, pas de shell).

---

## 7. C5 IaC : `fix/c5-iac-checkov` (B)

| # | Étape | État | DECISIONS |
|---|---|---|---|
| 7.1 | Scan Checkov initial de `infra/` | ✅ | — |
| 7.2 | Corriger `infra/main.tf` (bucket, pare-feu, Cloud SQL) | ✅ | — |
| 7.3 | Corriger `infra/k8s-deployment.yaml` | ✅ | — |
| 7.4 | Exceptions en `checkov:skip` justifiées | ✅ | — |
| 7.5 | Workflow `checkov.yml` (`soft_fail: false`) | ✅ | — |
| 7.6 | Relecture par A, thème par thème | ✅ | — |
| 7.7 | Ajouts de A : Private Service Access + justifications des exceptions | ✅ | — |
| 7.8 | PR #7, fusion | ✅ | — |
| 7.9 | Fermer les 2 alertes d'exception dans Security → Code scanning | ⬜ | — |

**7.1 Scan initial**

```bash
docker run --rm -v ${PWD}/infra:/infra bridgecrew/checkov -d /infra --compact --quiet
```
- Résultat : **23 échecs Terraform, 19 Kubernetes**. Après correction : **0 et 0**, 1 exception chacun.

**7.2 Terraform**
- Bucket : binding `allUsers` supprimé, `public_access_prevention = "enforced"`, accès uniforme, versioning, logs vers un bucket dédié.
- Pare-feu : SSH limité à Google IAP (`35.235.240.0/20`), port 5432 retiré, VPC dédié au lieu de `default`.
- Cloud SQL : IP privée seulement, `ssl_mode = TRUSTED_CLIENT_CERTIFICATE_REQUIRED`, backups + PITR, `deletion_protection`, PostgreSQL 18, flags de journalisation (pgAudit, connexions, erreurs).

**7.3 Kubernetes**
- `privileged: false`, `runAsNonRoot` + UID 65532, `allowPrivilegeEscalation: false`, `capabilities.drop: ALL`, seccomp `RuntimeDefault`.
- `readOnlyRootFilesystem: true` + `emptyDir` sur `/tmp` (la base SQLite y est écrite).
- `requests`/`limits` CPU-RAM, probes sur `/health`, tag `1.0.0` au lieu de `:latest`, pas de token de service account, `NetworkPolicy`.

**7.4 Exceptions**
- `CKV_GCP_62` sur le bucket de logs : il ne peut pas se journaliser lui-même.
- `CKV_K8S_43` (digest) : le digest n'existe qu'après le build et le scan, la CI l'injecte au déploiement. Justification reformulée en 7.7 : pas de registre dans le TP, donc pas de digest réel.

**7.5 `checkov.yml`** : Terraform + Kubernetes, `soft_fail: false`, SARIF, actions fixées par hash.

**7.6 Relecture par A**

Méthode : pour chaque thème, comparer le code avant (branche locale `c5-etat-initial`, jamais poussée) et après, puis relancer Checkov sur les seules règles du thème.

```bash
git switch -c c5-etat-initial --no-track origin/main
docker run --rm -v "$PWD/infra":/w ghcr.io/bridgecrewio/checkov:3.4.15 -d /w --compact --quiet
```
- Crée une branche locale sur l'état d'origine (`--no-track` : pas de lien avec GitHub, pas de push par erreur), puis scanne `infra/`.
- `--quiet` : n'affiche que les échecs.

```bash
git diff c5-etat-initial fix/c5-iac-checkov -- infra/main.tf
docker run --rm -v "$PWD/infra":/w ghcr.io/bridgecrewio/checkov:3.4.15 -d /w --framework terraform --check CKV_GCP_28,CKV_GCP_29,CKV_GCP_62,CKV_GCP_78,CKV_GCP_114 --compact
```
- `git diff A B -- fichier` : ce qui change entre les deux branches, pour ce fichier.
- `--check` : ne teste que les règles d'un thème (ici le bucket).

| Thème | Règles Checkov | Échecs avant → après | Dans le sujet |
|---|---|:-:|:-:|
| Bucket GCS | `GCP_28, 29, 62, 78, 114` | 5 → 0 | ✅ |
| Pare-feu | `GCP_2, 134` | 2 → 0 | ✅ |
| Cloud SQL : accès | `GCP_6, 11, 14, 60, 79` | 5 → 0 | ✅ |
| Cloud SQL : journaux (`database_flags`) | `GCP_51, 52, 53, 54, 108, 109, 110, 111, 137, 145`, `CKV2_GCP_13` | 11 → 0 | — |
| Conteneur : droits | `K8S_16, 20, 23, 28, 29, 31, 37, 40` | 8 → 0 | ✅ |
| Disque, ressources, image | `K8S_10, 11, 12, 13, 14, 22, 43` | 7 → 0 (1 exception) | ✅ |
| Santé, réseau | `K8S_8, 9, 38`, `CKV2_K8S_6` | 4 → 0 | — |

Les thèmes hors sujet sont corrigés parce que `soft_fail: false` impose 0 échec.

**À retenir pour l'oral :**
- Une erreur Checkov disparaît soit en corrigeant le réglage, soit en supprimant la ressource dangereuse (`GCP_28` n'est plus testée : le binding `allUsers` n'existe plus).
- Checkov ne voit pas tout : `force_destroy = true` n'était pas signalé.
- `imagePullPolicy: Always` : avec `:latest`, c'est la valeur par défaut ; avec `1.0.0`, la valeur par défaut devient `IfNotPresent`, donc `K8S_15` aurait échoué.
- `log_min_duration_statement = -1` et `log_statement = ddl` : ne pas copier le texte des requêtes, donc des données sensibles, dans les logs.
- **En Kubernetes, `# checkov:skip=` est ignoré par Checkov** : seule l'annotation `checkov.io/skip1` fonctionne. Prouvé sur une copie :

```bash
mkdir -p /tmp/c5-skiptest && cp infra/k8s-deployment.yaml /tmp/c5-skiptest/
sed -i 's|^    checkov.io/skip1: .*|    # checkov:skip=CKV_K8S_43:test|' /tmp/c5-skiptest/k8s-deployment.yaml
docker run --rm -v /tmp/c5-skiptest:/w ghcr.io/bridgecrewio/checkov:3.4.15 -d /w --framework kubernetes --check CKV_K8S_43 --compact
```
- Remplace l'annotation par le commentaire, dans une copie. Résultat : `Failed checks: 1`.

```bash
docker run --rm -v /tmp/c5-avant:/w ghcr.io/bridgecrewio/checkov:3.4.15 -d /w --quiet --compact > /dev/null; echo $?
```
- `$?` : code de sortie de Checkov. **1** sur l'état initial (job rouge), **0** après correction (job vert). Contrairement à Trivy (`exit-code: "1"` à ajouter), Checkov bloque déjà par défaut : `soft_fail: false` le confirme.

**7.7 Ajouts de A (commit `012bd07`)**
- **Private Service Access** dans `main.tf` : `google_compute_global_address` (plage d'adresses réservée pour Google), `google_service_networking_connection` (appairage du VPC avec le réseau de Google) et `depends_on` sur la base. Sans eux, une Cloud SQL en IP privée ne se déploie pas, et ni Checkov ni `terraform validate` ne le détectent.
- **Justifications des 2 exceptions en français** ; celle de `CKV_K8S_43` rendue exacte : pas de registre dans le TP, donc pas de digest réel (un faux digest serait pire qu'une exception).

```bash
rm -rf /tmp/c5-tf && cp -r infra /tmp/c5-tf
docker run --rm -u $(id -u):$(id -g) -e HOME=/tmp -v /tmp/c5-tf:/w -w /w hashicorp/terraform:1.9 init -backend=false
docker run --rm -u $(id -u):$(id -g) -e HOME=/tmp -v /tmp/c5-tf:/w -w /w hashicorp/terraform:1.9 validate
```
- Travaille sur une copie : `init` télécharge le provider dans `.terraform/`, à ne pas mettre dans le dépôt.
- `-u $(id -u):$(id -g)` : fichiers créés avec mon utilisateur et pas root.
- Résultat : `Success!`, et Checkov toujours à 0 échec.

**7.8** PR #7 fusionnée (`9e07795`).

**7.9 Reste à faire** : l'onglet Security affiche les 2 exceptions comme alertes « open » (GitHub ne tient pas compte du marquage « ignoré » du SARIF). Les fermer à la main : Dismiss → Won't fix, avec la justification. Le chemin de l'alerte Kubernetes (`infra/infra/...`) est un défaut de Checkov, sans conséquence.

**Limites connues (pour l'oral) :** la règle SSH via IAP ne protège aucune VM (il n'y en a pas) ; la NetworkPolicy n'est appliquée que si le plugin réseau du cluster la gère ; pgAudit est activé mais pas configuré (`CREATE EXTENSION`, `pgaudit.log`) ; mTLS plus strict que `ENCRYPTED_ONLY`, mais il faut gérer des certificats côté application.

---

## 8. C6 Priorisation : `feat/c6-triage-prioritization`

> Commence une fois l'export Trivy de B (étape 5.1) fusionné dans `main`.

| # | Étape | État | DECISIONS |
|---|---|---|---|
| 8.0 | Mettre la branche à jour sur `main` | ✅ | — |
| 8.1 | `evaluate_vulnerability` : score et P0 à P4 | ✅ | §5 |
| 8.2 | `parse_trivy_report` : lecture du JSON Trivy | ✅ | — |
| 8.3 | Test sur le mock (2/2/2/3/3) | ✅ | §5 |
| 8.4 | Preuves KEV + atteignabilité, `enrich_trivy_findings` | ✅ | §5 |
| 8.5 | Rapport : `ranking_table` (tableau de classement) | ✅ | — |
| 8.6 | Rapport : `generate_markdown_report` | ✅ | §5 |
| 8.7 | Brancher l'enrichissement et le rapport dans `main()` | ✅ | — |
| 8.8 | Lancer `python triage/prioritize.py`, ce qui génère `triage/report_p0_p4.md` | ✅ | §5 |
| 8.9 | Commit, mise à jour sur `main`, PR #12, fusion | ✅ | — |
| 8.10 | DECISIONS §5 (sur `docs/decisions`) | ✅ | §5 |

**8.0** La branche avait été créée juste après la purge (`02fc26a`), sans aucun commit à elle.
```bash
git switch main && git pull
git switch feat/c6-triage-prioritization
git rebase main
```
- `rebase main` : comme la branche n'a aucun commit propre, Git la fait simplement avancer jusqu'à `main`. Elle récupère C1 à C5, dont l'export Trivy de B (`triage/trivy_initial_report.json`, commit `cca90a7`).

**8.1 `evaluate_vulnerability`** ✅ : Score = Contexte × Sévérité × Exploitabilité, puis priorité via la table `PRIORITY_MATRIX` (du seuil le plus haut au plus bas, `break` au premier atteint).
- **Multiplication :** une CVE `UNREACHABLE` (exploitabilité 0) tombe à 0, donc en P4, quel que soit son CVSS. Exemple : xz-utils, CVSS 10, finit en P4 (3×3×0).
- **Crochets `[...]` plutôt que `.get()` :** une valeur inconnue fait planter le script au lieu de lui donner un score inventé.
- **Test sur le mock :** 2 P0, 2 P1, 2 P2, 3 P3, 3 P4, conforme au calcul à la main.

**8.2 `parse_trivy_report`** ✅ : lit `Results[].Vulnerabilities[]` du JSON Trivy (repli sur le SARIF si le JSON manque) et produit le même format que le mock.
- CVSS : note NVD, sinon GHSA.
- Trivy ne fournit que la sévérité. `asset_context` (`INTERNET_FACING_CRITICAL`) et `exploitability` (`NO_KNOWN_EXPLOIT`) sont des **valeurs par défaut**.
- **Scan brut :** 28 CVE, 12 P2 (les HIGH) et 16 P3, **aucun P0 ni P1**. Sans contexte, rien ne ressort comme urgent.
- Piège rencontré : `IndentationError` (5 espaces au lieu de 4). Vérification : `python -m py_compile triage/prioritize.py`.

**8.4 Enrichissement (preuves)**
- **CISA KEV** (catalogue officiel, version 2026.12.16) : **aucune** des 28 CVE n'y figure. Les 2 CVE marquées `CISA_KEV_EXPLOITED` dans le mock n'y sont pas non plus : le mock est fictif.
- **Atteignabilité :** `app/` n'importe ni `requests`, ni `urllib3`, ni `jinja2`, ni `pytest`. `uv pip show` montre que seul `requests` dépend de `urllib3`, et que rien ne dépend des autres.
```bash
grep -n "import" app/*.py
uv pip show requests urllib3 jinja2 python-multipart pytest | grep -E "^(Name|Required-by)"
```
- `grep` : liste tous les imports de l'appli. On n'y trouve que `os`, `sqlite3`, `hashlib`, `re`, `subprocess`, `yaml`, `fastapi`, `pydantic` et `app.*`.
- `uv pip show` : `Required-by` liste les paquets qui ont besoin de celui-ci. Il est vide partout, sauf `urllib3 ← requests`.
- Conclusion : ni l'appli ni ses dépendances n'exécutent ces paquets, donc `UNREACHABLE`.
- `pytest` est **installé dans l'image de prod** (le Dockerfile installe tout `requirements.txt`) mais n'est jamais lancé. Piste d'amélioration : un `requirements-dev.txt` séparé.
- `enrich_trivy_findings` + `REACHABILITY_OVERRIDES` (paquet → justification) : copie de chaque CVE (`{**f, ...}`), passée en `UNREACHABLE` si son paquet est listé. Le brut reste intact pour la comparaison. **Résultat :** brut 12 P2 / 16 P3, enrichi 5 P2 / 4 P3 / 19 P4.
- Vérification KEV refaite par A :
```bash
curl -sL https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json -o /tmp/kev.json
```
  puis un script Python qui croise les 28 CVE avec l'ensemble des `cveID` du catalogue, avec pour résultat « aucune dans le KEV ». Le catalogue n'est pas versionné (il change chaque jour) : on note seulement la date de vérification.
- `python-multipart` est gardé en `NO_KNOWN_EXPLOIT` (choix prudent) : c'est l'analyseur HTTP d'une API exposée, et il suffirait d'ajouter une route `Form`/`UploadFile` pour qu'il devienne atteignable.

**8.5 à 8.8 Rapport** : `ranking_table` (un tableau de classement, réutilisé pour le mock et pour Trivy) et `generate_markdown_report` (synthèse à 3 colonnes Mock / Trivy brut / Trivy enrichi, tableau des métadonnées absentes d'un scanner brut, classements, preuves). Libellés en français. Démo : `python triage/prioritize.py`.

**8.9 Commit et PR #12**
```bash
git add triage/prioritize.py      # puis commit feat(triage)
git add triage/report_p0_p4.md    # puis commit docs(triage)
git stash
git switch main && git pull
git switch feat/c6-triage-prioritization
git rebase main
git stash pop
git push -u origin feat/c6-triage-prioritization
gh pr create --base main ...
```
- 2 commits : le code, puis le rapport généré. `suivi.md` n'est jamais ajouté.
- `rebase` après le `pull` : la branche part du `main` qui contient la PR #11 (actions fixées par hash).
- Le « Warning: 1 uncommitted change » de `gh` concerne `suivi.md` : c'est normal.

---

## 9. DECISIONS.md et rendu : `docs/decisions`

| # | Étape | État | DECISIONS |
|---|---|---|---|
| 9.0 | Committer le suivi et les rapports Gitleaks dans `docs/tmp/` | ✅ | — |
| 9.1 | Rédiger les sections 1, 2, 5 (A) | ✅ | §1, §2, §5 |
| 9.2 | Rédiger les sections 3, 4 (B) | ✅ | §3, §4 |
| 9.3 | Relecture : version raccourcie (1 191 → 837 mots, sans retirer de preuve), Antonin ajouté aux auteurs | 🔄 (relecture de B) | — |
| 9.4 | Vérifier les 7 workflows verts et l'onglet Security (dont les 2 alertes Checkov, voir 7.9) | ⬜ | — |
| 9.5 | Vérifier les deux noms dans l'historique Git | ⬜ | — |
| 9.6 | 30 min d'échange A ↔ B sur tout le dépôt | ⬜ | — |

**9.3 Remarque :** en scannant `docs/decisions` avec Semgrep, on a obtenu 5 alertes. Ce n'est pas une régression : la branche était en retard sur `main` (créée avant la fusion de la C2). Après `git rebase main`, elle contient le code corrigé. Le `rebase` a réécrit ses commits, d'où le `git push --force-with-lease` (et non un `git pull`, qui mélangerait l'ancienne et la nouvelle version).

**9.0** Le suivi et les deux rapports Gitleaks (valeurs masquées par `--redact`) sont versionnés dans `docs/tmp/`.
- **Laissés hors du dépôt :** `secrets_a_purger.txt` (secrets en clair : le committer annulerait la purge) et les PDF de cours (supports de l'intervenant, dépôt public).
- `git add` fichier par fichier plutôt que `git add docs/`, pour ne rien embarquer par erreur. Après le commit, Gitleaks doit toujours trouver **1** fuite (la clé de test).

```bash
git push -u origin docs/decisions
```
- Envoie la branche sur GitHub. `-u` relie la branche locale à la branche distante, pour les prochains `push` et `pull`.

```bash
gh repo set-default MartinFraysse/payflow-insecure-api
gh pr create --base main --title "..." --body "..."
```
- `set-default` : notre dépôt est un fork, et `gh` ne savait pas s'il devait ouvrir la PR sur le fork ou sur le dépôt du prof. On choisit **le fork** (sinon la PR serait visible par toutes les équipes).
- `pr create` : ouvre la PR de `docs/decisions` vers `main` → **PR #1**. À fusionner tôt, pour que toutes les branches partent d'un `main` qui contient le suivi.

**9.1 `DECISIONS.md` §1 (secrets)** rédigé : secrets trouvés, correction (purge **puis** `os.getenv`, dans l'ordre réel), preuve live, allowlist, CI. Titres du modèle du prof gardés en anglais, contenu en français. Contrainte de l'énoncé : **1 page maximum pour les 5 sections**.
