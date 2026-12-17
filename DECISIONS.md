# 📑 Security Architecture Decisions & Triage Log (`payflow-insecure-api`)

**Author(s):** Martin Fraysse, Antonin Labarthe
**Target Length:** 1 page maximum — concise, factual, and technical.

---

## 1. Secret Management — Gitleaks, TruffleHog & Revocation
* **Secrets trouvés :** Gitleaks et TruffleHog (code et tout l'historique) détectent un `.env` ajouté au commit `2a17b1d` puis supprimé par un simple `git rm` (clés AWS, Stripe, Anthropic, mot de passe de base), et deux secrets en dur dans `app/config.py` (`JWT_SIGNING_KEY`, `STRIPE_WEBHOOK_SECRET`).
* **Correction :** historique purgé avec `git-filter-repo` (`.env` retiré de tous les commits, valeurs de `config.py` remplacées par `***REMOVED***`) puis force-push : 0 secret après la purge. Les secrets sont désormais lus par `os.getenv`, sans valeur par défaut.
* **Preuve live :** un token GitHub sans permission, testé en local, est détecté `Verified`, puis révoqué une minute après : retour à `0 verified` (preuves masquées dans `docs/tmp/`). La révocation prime sur la purge, car un secret publié a déjà pu être copié.
* **Allowlist :** la fausse clé `sk_test_…` n'est ignorée que dans `tests/test_api.py` (`condition = "AND"` : bon fichier et bonne clé).
* **CI :** `gitleaks.yml` et `trufflehog.yml` scannent tout l'historique (`fetch-depth: 0`) et bloquent ; TruffleHog seulement sur les secrets actifs (`--only-verified`).

---

## 2. SAST — False Positive Requalification (`app/main.py`)
* **Faux positif :** `GET /invoices/{invoice_id}/etag`, règle Semgrep `insecure-hash-algorithm-md5`. MD5 n'y hache que des données publiques (`invoice_id:amount:currency`) pour produire un ETag de cache : ni authentification ni intégrité, une collision donnerait au pire un cache périmé.
* **Contrat métier :** `test_invoice_cache_etag_format` impose un MD5 de 32 caractères, attendu par le CDN ; SHA-256 casserait le test.
* **Traitement :** `# nosemgrep: <ID de la règle>` sur cette seule ligne, justifié en commentaire (sans ID, toutes les règles seraient muettes). Alerte fermée dans Security.
* **Vraies failles corrigées :** injection SQL (requête paramétrée), injection de commande (sans shell, avec liste blanche), désérialisation YAML (`yaml.safe_load`). Semgrep `--error` : 5 alertes → 0, `pytest` 6/6.

---

## 3. SCA — Direct vs. Transitive Dependencies & Reachability
* **Directe ou transitive :** `fastapi==0.109.0` (directe) installait `starlette 0.35.1` (transitive, absente de `requirements.txt`), touchée par CVE-2024-47874 (DoS multipart). `trivy fs` ne la voit pas, `trivy image` si. Correction : `fastapi 0.168.0` et `starlette 1.10.0` épinglée. Scan : 28 CVE (12 HIGH) → 0, `pytest` 6/6, sans `.trivyignore`.
* **Reachability :** la faille est dans le parsing `multipart/form-data`. Aucun endpoint ne déclare `Form`, `File` ou `UploadFile`, le seul POST reçoit du JSON, et FastAPI n'appelle ce parseur que pour un formulaire. Non atteignable aujourd'hui, mais corrigée : un futur endpoint d'upload la rendrait atteignable (code drift).
* **CI :** `trivy-fs.yml` bloque sur les HIGH/CRITICAL corrigeables (`ignore-unfixed`, SARIF, `limit-severities-for-sarif: true`, sans quoi les MEDIUM bloqueraient aussi) et produit un JSON informatif. Actions fixées par hash de commit ; `main` protégée (PR et checks obligatoires, pas de force-push).
* **Preuve du blocage :** 5 CVE MEDIUM (`jinja2` 3.1.2, commit `65c84f7`) laissent Trivy au vert ; 5 CVE HIGH (`python-multipart` 0.0.6, commit `17bc696`) le font échouer.

---

## 4. Container Hardening — Before vs. After
| Metric | Initial `Dockerfile` (Vulnerable) | Hardened `Dockerfile` (Multi-Stage / Non-Root) |
| :--- | :---: | :---: |
| **Image Size (MB)** | 1 800 (`python:3.12`) | 147 (`distroless/python3-debian13:nonroot`) |
| **Runtime User (`UID`)** | `root (0)` | `nonroot (65532)` |
| **Shell / `curl` / `nc` Present** | Yes (+ `wget`, `vim`) | No (`exec: "sh": executable file not found`) |
| **Trivy `HIGH` / `CRITICAL` CVEs** | 182 / 1 | 0 / 0 |

* **Multi-stage :** le stage `builder` (`python:3.13-slim-trixie`) installe les dépendances dans `/deps`, puis il est jeté ; l'image finale ne reçoit que `/deps` et `app/`. Pas de venv : ses liens pointeraient vers un Python absent de Distroless.
* **debian13 plutôt que debian12 :** debian12 gardait 48 HIGH déjà corrigées chez Debian mais non reconstruites ; debian13 → 0.
* **CI :** `trivy-image.yml` bloque sur les HIGH/CRITICAL corrigeables, puis un smoke test vérifie `/health`, un UID ≠ 0 et l'absence de shell.

---

## 5. Automated Risk Triage — Real Trivy Export vs. Enriched Mock Dataset
* **Limite du scanner brut :** Trivy ne donne que la sévérité, sans contexte d'actif, statut CISA KEV ni atteignabilité. Ses 28 CVE tombent en P2 (12) ou P3 (16) : rien d'urgent, rien de clôturable.
* **Formule multiplicative :** une exploitabilité à 0 annule le score. xz-utils (CVSS 10.0, `UNREACHABLE`) donne 3×3×0 = 0, donc P4 ; CVE-2024-24762, marquée KEV dans le mock, donne 3×3×3 = 27, donc P0 (P2 sans le KEV).
* **Scan réel enrichi :** 0/28 dans le catalogue CISA KEV. `grep import app/*.py` et `uv pip show` (`Required-by`) prouvent que pytest, requests, urllib3 et jinja2 ne sont jamais exécutés : 19/28 en P4. `python-multipart` reste ouvert par prudence, car une seule route `Form` suffirait : 5 P2 et 4 P3.
* **Limites :** atteignabilité vérifiée à la main, par paquet (`REACHABILITY_OVERRIDES`), sans contrôle automatique d'un nouvel import. P4 ne veut pas dire ignoré : tout a été mis à jour en C3.
