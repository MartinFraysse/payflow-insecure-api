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
* **Endpoint & Semgrep Rule ID:** *(e.g. `GET /invoices/{invoice_id}/etag` — exact rule ID)*
* **Source → Sink Analysis & Business Rationale:** *(explain why MD5 is non-cryptographic here, why the ETag contract must be preserved, and how `# nosemgrep` was documented)*

---

## 3. SCA — Direct vs. Transitive Dependencies & Reachability
* **Concrete example from this repository:** *(e.g. `fastapi` → `starlette`, `requests` → `urllib3`)*
* **Reachability assessment methodology:** *(how to verify whether a vulnerable function is actually reachable at runtime)*

---

## 4. Container Hardening — Before vs. After
| Metric | Initial `Dockerfile` (Vulnerable) | Hardened `Dockerfile` (Multi-Stage / Non-Root) |
| :--- | :---: | :---: |
| **Image Size (MB)** | *(fill in)* | *(fill in)* |
| **Runtime User (`UID`)** | `root (0)` | *(fill in)* |
| **Shell / `curl` / `nc` Present** | Yes | *(fill in)* |
| **Trivy `HIGH` / `CRITICAL` CVEs** | *(fill in)* | *(fill in)* |

---

## 5. Automated Risk Triage — Real Trivy Export vs. Enriched Mock Dataset
* **Raw Trivy output vs. P0–P4 Risk Matrix:** *(explain what metadata a raw SCA scanner lacks — asset exposure, CISA KEV status, code reachability — and why a CVSS 9.8/10.0 `UNREACHABLE` CVE drops to `P4` while an actively exploited CVE escalates to `P0`)*
