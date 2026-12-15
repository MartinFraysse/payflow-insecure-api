# 📑 Security Architecture Decisions & Triage Log (`payflow-insecure-api`)

**Author(s):** Martin Fraysse 
**Target Length:** 1 page maximum — concise, factual, and technical.

---

## 1. Secret Management — Gitleaks, TruffleHog & Revocation
* **Secrets trouvés :** Gitleaks et TruffleHog ont scanné le code et tout l'historique Git.
  * `.env`, ajouté au commit `2a17b1d` puis supprimé par un simple `git rm` : clés AWS, Stripe, Anthropic et mot de passe de base de données, toujours lisibles dans l'historique.
  * `app/config.py` (commit `5ec73e6`) : `JWT_SIGNING_KEY` et `STRIPE_WEBHOOK_SECRET` écrits en dur.
* **Correction :**
  * L'historique a été purgé avec `git-filter-repo` : `.env` supprimé de tous les commits, les deux valeurs de `config.py` remplacées par `***REMOVED***`, puis force-push. Après la purge : 0 secret pour Gitleaks et TruffleHog.
  * Les secrets de `app/config.py` sont ensuite lus dans les variables d'environnement (`os.getenv`), sans valeur par défaut : plus aucun secret n'est écrit dans le code.
* **Preuve live TruffleHog :** un token GitHub sans aucune permission, testé en local, a été détecté comme `Verified` (14/12, 23:50). Il a été supprimé une minute après, et le scan suivant est revenu à `0 verified`. Preuves masquées dans `docs/tmp/`. La révocation passe avant la purge : un secret publié a déjà pu être copié (clones, forks), seule sa révocation le rend inutilisable.
* **Allowlist `.gitleaks.toml` :** la clé `sk_test_…` de `tests/test_api.py` est fausse, elle sert à un test. Elle est ignorée uniquement dans ce fichier (`condition = "AND"` : bon fichier **et** bonne clé), pour qu'un vrai secret ailleurs reste détecté.
* **CI :** `gitleaks.yml` et `trufflehog.yml` scannent tout l'historique (`fetch-depth: 0`) à chaque push et bloquent en cas de fuite. TruffleHog ne bloque que les secrets actifs (`--only-verified`) ; `--fail` n'est pas répété, car l'action l'ajoute déjà.

---

## 2. SAST — False Positive Requalification (`app/main.py`)
* **Endpoint et règle :** `GET /invoices/{invoice_id}/etag`, règle `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5` (WARNING) sur `hashlib.md5(...)`. Semgrep repère le motif, pas l'usage.
* **Source → Sink :** `invoice_id` passe par une requête paramétrée ; MD5 ne hache que `invoice_id:amount:currency`, des données publiques sans secret. Le résultat est un ETag de cache HTTP : il n'authentifie rien et ne garantit aucune intégrité. Une collision donnerait au pire un cache périmé, sans impact sécurité.
* **Contrat métier :** `test_invoice_cache_etag_format` impose le MD5 exact sur 32 caractères, attendu par le CDN ; SHA-256 (64 caractères) casserait le test et le cache.
* **Traitement :** `# nosemgrep: <ID de la règle>` sur cette seule ligne (un `nosemgrep` sans ID ferait taire toutes les règles), justification en commentaire au-dessus ; alerte fermée dans Security (Won't fix). Alternative possible : `hashlib.md5(..., usedforsecurity=False)`.
* **Vraies failles corrigées :** injection SQL (requête paramétrée), injection de commande (liste d'arguments sans shell + liste blanche), désérialisation YAML (`yaml.safe_load`). Semgrep (`p/default` + `p/python`, `--error`, SARIF) : 5 alertes → 0, `pytest` 6/6.

---

## 3. SCA — Direct vs. Transitive Dependencies & Reachability
* **Directe ou transitive :** `fastapi==0.109.0` est **directe** (écrite dans `requirements.txt`) ; elle installait `starlette 0.35.1`, **transitive** (absente du fichier), touchée par CVE-2024-47874 (DoS sur formulaires multipart). `trivy fs` ne la voit pas (il ne lit que `requirements.txt`), `trivy image` la détecte dans l'image construite. Correction : `fastapi 0.168.0` et `starlette 1.10.0` épinglée explicitement. Scan initial : 28 CVE (12 HIGH) → 0, `pytest` 6/6, aucun `.trivyignore` nécessaire.
* **Reachability :** (1) l'avis situe la faille dans le parsing `multipart/form-data` ; (2) aucun endpoint de `app/main.py` ne déclare `Form`, `File`, `UploadFile` ni n'appelle `request.form()`, le seul POST reçoit du JSON ; (3) côté framework (leçon Log4Shell), FastAPI n'appelle ce parseur que pour un paramètre de formulaire et uvicorn ne parse pas les corps. **Non atteignable aujourd'hui**, mais corrigée quand même : le correctif existe et ne casse rien. Même constat pour `requests` (jamais importé). **Code drift :** un futur endpoint d'upload la rendrait atteignable ; le scan à chaque PR le détecterait.
* **CI :** `trivy-fs.yml` lance deux scans à chaque push et à chaque PR vers `main`.
  * **Bloquant (SARIF, `exit-code: "1"`) :** échoue sur une CVE HIGH ou CRITICAL corrigeable. Sans correctif (`ignore-unfixed`), bloquer n'aiderait personne. `limit-severities-for-sarif: true` est nécessaire : sinon l'action ignore `severity` en SARIF et bloque aussi sur les MEDIUM et LOW.
  * **Informatif (JSON, `exit-code: "0"`) :** garde toutes les gravités, sans bloquer.
  * Les actions de ce workflow sont fixées par hash de commit, car un tag peut être déplacé vers du code piégé.
* **Protection de `main` :** la CI s'exécute après le push et ne suffit pas à empêcher une fusion. Une règle GitHub impose donc une PR et les checks Trivy, `pytest`, Gitleaks et TruffleHog au vert, interdit le force-push et la suppression, sans exception pour personne.
* **Preuve du blocage :** sur une branche jetable, 5 CVE MEDIUM (`jinja2` 3.1.2, commit `65c84f7`) laissent Trivy au vert ; 5 CVE HIGH (`python-multipart` 0.0.6, commit `17bc696`) le font échouer.

---

## 4. Container Hardening — Before vs. After
| Metric | Initial `Dockerfile` (Vulnerable) | Hardened `Dockerfile` (Multi-Stage / Non-Root) |
| :--- | :---: | :---: |
| **Image Size (MB)** | 1 800 (`python:3.12`) | 147 (`distroless/python3-debian13:nonroot`) |
| **Runtime User (`UID`)** | `root (0)` | `nonroot (65532)` |
| **Shell / `curl` / `nc` Present** | Yes (+ `wget`, `vim`) | No (`exec: "sh": executable file not found`) |
| **Trivy `HIGH` / `CRITICAL` CVEs** | 182 / 1 | 0 / 0 |

* **Multi-stage :** le stage `builder` (`python:3.13-slim-trixie`) installe les dépendances dans `/deps` (`pip --target`) puis est jeté ; l'image finale ne reçoit que `/deps` et `app/`. Pas de venv : ses liens pointent vers `/usr/local/bin/python3`, absent de Distroless. Même version de Python (3.13) dans les deux stages.
* **Distroless debian12 écartée :** 48 HIGH sur des paquets déjà corrigés chez Debian mais non reconstruits ; debian13 → 0.
* **CI :** `trivy-image.yml` construit l'image, bloque sur HIGH/CRITICAL corrigeables, puis un smoke test vérifie `/health`, un UID ≠ 0 et l'absence de shell.

---

## 5. Automated Risk Triage — Real Trivy Export vs. Enriched Mock Dataset
* **Raw Trivy output vs. P0–P4 Risk Matrix:** *(explain what metadata a raw SCA scanner lacks — asset exposure, CISA KEV status, code reachability — and why a CVSS 9.8/10.0 `UNREACHABLE` CVE drops to `P4` while an actively exploited CVE escalates to `P0`)*
