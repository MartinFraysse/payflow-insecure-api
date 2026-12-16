# PayFlow — Rapport de priorisation des vulnérabilités SCA (P0–P4)

Score = Contexte de l'actif (1–3) × Sévérité CVSS (1–3) × Exploitabilité réelle (0–3)

## 1. Synthèse comparative

| Priorité | SLA | Mock | Trivy (brut) | Trivy (enrichi) |
|---|---|---|---|---|
| P0 | < 24 h | 2 | 0 | 0 |
| P1 | 7 jours | 2 | 0 | 0 |
| P2 | 30 jours | 2 | 12 | 5 |
| P3 | 90 jours | 3 | 16 | 4 |
| P4 | Clôturé | 3 | 0 | 19 |
| **Total** | | 12 | 28 | 28 |

## 2. Métadonnées absentes d'un scanner SCA brut

| Métadonnée | Mock | Trivy (brut) | Trivy (enrichi) |
|---|---|---|---|
| Contexte de l'actif | Fourni pour chaque actif (3 niveaux) | Absent | Par défaut `INTERNET_FACING_CRITICAL` (API publique) |
| CISA KEV | Fourni | Absent | Catalogue officiel vérifié le 2026-12-16 : 0 / 28 listées |
| Atteignabilité (reachability) | Fourni | Absent | Imports + dépendances vérifiés : 19 / 28 non atteignables |

## 3. Classement détaillé — Mock (`vuln_export.json`)

| # | CVE | Paquet | Sévérité | CVSS | Contexte | Exploitabilité | Score | Priorité | SLA |
|---|---|---|---|---|---|---|---|---|---|
| 1 | CVE-2024-24762 | python-multipart 0.0.6 | CRITICAL | 9.1 | INTERNET_FACING_CRITICAL | CISA_KEV_EXPLOITED | 3×3×3 = **27** | **P0** | < 24 h |
| 2 | CVE-2024-47874 | starlette 0.35.1 | HIGH | 8.7 | INTERNET_FACING_CRITICAL | CISA_KEV_EXPLOITED | 3×2×3 = **18** | **P0** | < 24 h |
| 3 | CVE-2024-37891 | urllib3 1.26.16 | CRITICAL | 9.0 | INTERNAL_SENSITIVE | PUBLIC_POC | 2×3×2 = **12** | **P1** | 7 jours |
| 4 | CVE-2024-34064 | jinja2 3.1.2 | HIGH | 7.5 | INTERNET_FACING_CRITICAL | PUBLIC_POC | 3×2×2 = **12** | **P1** | 7 jours |
| 5 | CVE-2023-45803 | urllib3 1.26.16 | HIGH | 7.1 | INTERNAL_SENSITIVE | PUBLIC_POC | 2×2×2 = **8** | **P2** | 30 jours |
| 6 | CVE-2024-35195 | requests 2.31.0 | HIGH | 7.4 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3×2×1 = **6** | **P2** | 30 jours |
| 7 | CVE-2024-22195 | jinja2 3.1.2 | HIGH | 7.2 | INTERNAL_BATCH | PUBLIC_POC | 1×2×2 = **4** | **P3** | 90 jours |
| 8 | CVE-2024-53981 | python-multipart 0.0.6 | MEDIUM | 5.3 | INTERNAL_SENSITIVE | PUBLIC_POC | 2×1×2 = **4** | **P3** | 90 jours |
| 9 | CVE-2023-43804 | urllib3 1.26.16 | HIGH | 7.5 | INTERNAL_BATCH | NO_KNOWN_EXPLOIT | 1×2×1 = **2** | **P3** | 90 jours |
| 10 | CVE-2024-47081 | requests 2.31.0 | LOW | 3.7 | INTERNAL_BATCH | NO_KNOWN_EXPLOIT | 1×1×1 = **1** | **P4** | Clôturé |
| 11 | CVE-2024-3094 | xz-utils 5.6.0 | CRITICAL | 10.0 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×3×0 = **0** | **P4** | Clôturé |
| 12 | CVE-2023-35116 | jackson-databind 2.14.0 | CRITICAL | 9.8 | INTERNAL_SENSITIVE | UNREACHABLE | 2×3×0 = **0** | **P4** | Clôturé |

## 4. Classement détaillé — Trivy (enrichi)

| # | CVE | Paquet | Sévérité | CVSS | Contexte | Exploitabilité | Score | Priorité | SLA |
|---|---|---|---|---|---|---|---|---|---|
| 1 | CVE-2024-24762 | python-multipart 0.0.6 | HIGH | 7.5 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3×2×1 = **6** | **P2** | 30 jours |
| 2 | CVE-2024-53981 | python-multipart 0.0.6 | HIGH | 7.5 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3×2×1 = **6** | **P2** | 30 jours |
| 3 | CVE-2026-24486 | python-multipart 0.0.6 | HIGH | 7.5 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3×2×1 = **6** | **P2** | 30 jours |
| 4 | CVE-2026-42561 | python-multipart 0.0.6 | HIGH | 7.5 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3×2×1 = **6** | **P2** | 30 jours |
| 5 | CVE-2026-53539 | python-multipart 0.0.6 | HIGH | 7.5 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3×2×1 = **6** | **P2** | 30 jours |
| 6 | CVE-2026-40347 | python-multipart 0.0.6 | MEDIUM | 5.3 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3×1×1 = **3** | **P3** | 90 jours |
| 7 | CVE-2026-53537 | python-multipart 0.0.6 | LOW | 5.3 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3×1×1 = **3** | **P3** | 90 jours |
| 8 | CVE-2026-53538 | python-multipart 0.0.6 | LOW | 3.7 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3×1×1 = **3** | **P3** | 90 jours |
| 9 | CVE-2026-53540 | python-multipart 0.0.6 | LOW | 3.7 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3×1×1 = **3** | **P3** | 90 jours |
| 10 | CVE-2024-56201 | jinja2 3.1.2 | MEDIUM | 8.8 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×1×0 = **0** | **P4** | Clôturé |
| 11 | CVE-2025-27516 | jinja2 3.1.2 | MEDIUM | 8.8 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×1×0 = **0** | **P4** | Clôturé |
| 12 | CVE-2023-43804 | urllib3 1.26.16 | HIGH | 8.1 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×2×0 = **0** | **P4** | Clôturé |
| 13 | CVE-2026-97687 | urllib3 1.26.16 | HIGH | 8.1 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×2×0 = **0** | **P4** | Clôturé |
| 14 | CVE-2024-56326 | jinja2 3.1.2 | MEDIUM | 7.8 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×1×0 = **0** | **P4** | Clôturé |
| 15 | CVE-2025-66418 | urllib3 1.26.16 | HIGH | 7.5 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×2×0 = **0** | **P4** | Clôturé |
| 16 | CVE-2025-66471 | urllib3 1.26.16 | HIGH | 7.5 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×2×0 = **0** | **P4** | Clôturé |
| 17 | CVE-2026-21441 | urllib3 1.26.16 | HIGH | 7.5 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×2×0 = **0** | **P4** | Clôturé |
| 18 | CVE-2026-97689 | urllib3 1.26.16 | HIGH | 7.5 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×2×0 = **0** | **P4** | Clôturé |
| 19 | CVE-2025-71176 | pytest 8.0.0 | MEDIUM | 6.8 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×1×0 = **0** | **P4** | Clôturé |
| 20 | CVE-2024-37891 | urllib3 1.26.16 | MEDIUM | 6.5 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×1×0 = **0** | **P4** | Clôturé |
| 21 | CVE-2024-22195 | jinja2 3.1.2 | MEDIUM | 6.1 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×1×0 = **0** | **P4** | Clôturé |
| 22 | CVE-2025-50181 | urllib3 1.26.16 | MEDIUM | 6.1 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×1×0 = **0** | **P4** | Clôturé |
| 23 | CVE-2024-35195 | requests 2.31.0 | MEDIUM | 5.6 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×1×0 = **0** | **P4** | Clôturé |
| 24 | CVE-2026-25645 | requests 2.31.0 | MEDIUM | 5.5 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×1×0 = **0** | **P4** | Clôturé |
| 25 | CVE-2024-34064 | jinja2 3.1.2 | MEDIUM | 5.4 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×1×0 = **0** | **P4** | Clôturé |
| 26 | CVE-2024-47081 | requests 2.31.0 | MEDIUM | 5.3 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×1×0 = **0** | **P4** | Clôturé |
| 27 | CVE-2026-44431 | urllib3 1.26.16 | HIGH | 5.3 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×2×0 = **0** | **P4** | Clôturé |
| 28 | CVE-2023-45803 | urllib3 1.26.16 | MEDIUM | 4.2 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3×1×0 = **0** | **P4** | Clôturé |

## 5. Preuves d'atteignabilité

Vérifié avec ces deux commandes :

```bash
# 1. L'application importe-t-elle le paquet ?
grep -n "import" app/*.py
# 2. Une dépendance de l'application utilise-t-elle le paquet ? (champ Required-by)
uv pip show requests urllib3 jinja2 python-multipart pytest | grep -E "^(Name|Required-by)"
```

Résultat : aucun des paquets n'est importé par `app/`. `Required-by` est vide, sauf `urllib3` (requis par `requests`, lui-même jamais utilisé). `python-multipart` est gardé par prudence : FastAPI le charge dès qu'une route reçoit un formulaire.

Paquets classés non atteignables :

- `pytest` : Dépendance de test : jamais importée par app/ ni lancée par uvicorn
- `requests` : Ni importée par app/, ni requise par une dépendance d'exécution
- `urllib3` : Requise uniquement par requests, lui-même jamais importé à l'exécution
- `jinja2` : Aucun rendu de template dans app/ (pas d'import jinja2)
