#!/usr/bin/env python3
"""
PayFlow DevSecOps — Automated SCA Risk Triage Engine (P0 to P4)
Comparison: Enriched Mock Dataset vs. Real Trivy SCA Output

Objectives (Track 6):
1. Load the 12 enriched mock vulnerabilities from `triage/vuln_export.json`.
2. Parse your real Trivy SCA output (`triage/trivy_initial_report.json` generated via
   `trivy fs --format json --output triage/trivy_initial_report.json .`,
   or the SARIF file `triage/trivy_initial_report.sarif`).
3. Compute the risk score for every finding from both sources:
   Score = Asset_Context (1..3) * CVSS_Severity (1..3) * Real_Exploitability (0..3)
4. Classify each finding from P0 to P4 with its target SLA:
   - P0 (Score >= 18)  -> SLA < 24 Hours
   - P1 (Score 12..17) -> SLA 7 Days
   - P2 (Score 6..11)  -> SLA 30 Days
   - P3 (Score 2..5)   -> SLA 90 Days
   - P4 (Score 0..1)   -> Closed (False Positive / Unreachable)
5. Generate the comparative Markdown report `triage/report_p0_p4.md` containing:
   - Priority distribution comparison (Enriched Mock vs. Real Trivy SCA);
   - Ranked table for the Mock dataset (`vuln_export.json`);
   - Ranked table for your real Trivy SCA export.
"""

import json
from pathlib import Path
from typing import Any, Dict, List

ASSET_CONTEXT_SCORES = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}

SEVERITY_SCORES = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
    "LOW": 1,
}

EXPLOITABILITY_SCORES = {
    "CISA_KEV_EXPLOITED": 3,
    "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1,
    "UNREACHABLE": 0,
}

# (score minimum, priorité, SLA, action) : du plus grave au moins grave
PRIORITY_MATRIX = [
    (18, "P0", "< 24 h", "Correctif ou mitigation d'urgence (règle WAF, désactivation de la fonction)"),
    (12, "P1", "7 jours", "Mise à jour au prochain sprint"),
    (6, "P2", "30 jours", "Mise à jour planifiée"),
    (2, "P3", "90 jours", "Mise à jour lors de la maintenance courante"),
    (0, "P4", "Clôturé", "Faux positif / non atteignable : documenter et clôturer"),
]

BASE_DIR = Path(__file__).parent
MOCK_INPUT_FILE = BASE_DIR / "vuln_export.json"
TRIVY_JSON_FILE = BASE_DIR / "trivy_initial_report.json"
TRIVY_SARIF_FILE = BASE_DIR / "trivy_initial_report.sarif"
OUTPUT_REPORT = BASE_DIR / "report_p0_p4.md"


def load_mock_vulnerabilities(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def parse_trivy_report(
    trivy_json_path: Path,
    trivy_sarif_path: Path,
    default_asset: str = "payflow-insecure-api",
    default_context: str = "INTERNET_FACING_CRITICAL",
) -> List[Dict[str, Any]]:
    findings = []

    if trivy_json_path.exists():
        report = json.loads(trivy_json_path.read_text(encoding="utf-8"))
        for result in report.get("Results", []):
            for v in result.get("Vulnerabilities") or []:
                cvss = v.get("CVSS", {})
                source = cvss.get("nvd") or cvss.get("ghsa") or {}
                findings.append({
                    "cve_id": v["VulnerabilityID"],
                    "package": v["PkgName"],
                    "installed_version": v["InstalledVersion"],
                    "fixed_version": v.get("FixedVersion", ""),
                    "asset_name": default_asset,
                    "asset_context": default_context,
                    "severity": v["Severity"],
                    "cvss_score": source.get("V3Score", 0.0),
                    "exploitability": "NO_KNOWN_EXPLOIT",
                    "notes": v.get("Title", ""),
                })

    elif trivy_sarif_path.exists():
        sarif = json.loads(trivy_sarif_path.read_text(encoding="utf-8"))
        for run in sarif.get("runs", []):
            rules = {r["id"]: r for r in run["tool"]["driver"].get("rules", [])}
            for res in run.get("results", []):
                tags = rules.get(res["ruleId"], {}).get("properties", {}).get("tags", [])
                findings.append({
                    "cve_id": res["ruleId"],
                    "package": "",
                    "installed_version": "",
                    "fixed_version": "",
                    "asset_name": default_asset,
                    "asset_context": default_context,
                    "severity": next((t for t in tags if t in SEVERITY_SCORES), "UNKNOWN"),
                    "cvss_score": 0.0,
                    "exploitability": "NO_KNOWN_EXPLOIT",
                    "notes": res.get("message", {}).get("text", ""),
                })

    else:
        raise FileNotFoundError("Aucun rapport Trivy (JSON ou SARIF) trouvé dans triage/")

    return findings


# Contexte réel vérifié à la main (étape 8.4) : chaque valeur a sa preuve
REACHABILITY_OVERRIDES = {
    "pytest": "Dépendance de test : jamais importée par app/ ni lancée par uvicorn",
    "requests": "Ni importée par app/, ni requise par une dépendance d'exécution",
    "urllib3": "Requise uniquement par requests, lui-même jamais importé à l'exécution",
    "jinja2": "Aucun rendu de template dans app/ (pas d'import jinja2)",
}


def enrich_trivy_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    enriched = []
    for f in findings:
        reason = REACHABILITY_OVERRIDES.get(f["package"])
        if reason:
            f = {**f, "exploitability": "UNREACHABLE", "notes": reason}
        enriched.append(f)
    return enriched


def evaluate_vulnerability(vuln: Dict[str, Any]) -> Dict[str, Any]:
    ctx_score = ASSET_CONTEXT_SCORES[vuln["asset_context"]]
    sev_score = SEVERITY_SCORES[vuln["severity"].upper()]
    exp_score = EXPLOITABILITY_SCORES[vuln["exploitability"]]
    total_score = ctx_score * sev_score * exp_score

    for threshold, priority, sla, action in PRIORITY_MATRIX:
        if total_score >= threshold:
            break

    return {
        **vuln,
        "ctx_score": ctx_score,
        "sev_score": sev_score,
        "exp_score": exp_score,
        "score": total_score,
        "priority": priority,
        "sla": sla,
        "action": action,
    }


KEV_CHECK_DATE = "2026-12-16"


def ranking_table(results: List[Dict[str, Any]]) -> List[str]:
    lines = [
        "| # | CVE | Paquet | Sévérité | CVSS | Contexte | Exploitabilité | Score | Priorité | SLA |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for i, r in enumerate(results, start=1):
        lines.append(
            f"| {i} | {r['cve_id']} | {r['package']} {r['installed_version']} | {r['severity']} "
            f"| {r['cvss_score']} | {r['asset_context']} | {r['exploitability']} "
            f"| {r['ctx_score']}×{r['sev_score']}×{r['exp_score']} = **{r['score']}** "
            f"| **{r['priority']}** | {r['sla']} |"
        )
    return lines


def generate_markdown_report(
    mock_results: List[Dict[str, Any]],
    trivy_results: List[Dict[str, Any]],
    trivy_enriched: List[Dict[str, Any]],
    output_path: Path,
) -> None:
    def count(results, key, value):
        return sum(1 for r in results if r[key] == value)

    total = len(trivy_enriched)
    lines = [
        "# PayFlow — Rapport de priorisation des vulnérabilités SCA (P0–P4)",
        "",
        "Score = Contexte de l'actif (1–3) × Sévérité CVSS (1–3) × Exploitabilité réelle (0–3)",
        "",
        "## 1. Synthèse comparative",
        "",
        "| Priorité | SLA | Mock | Trivy (brut) | Trivy (enrichi) |",
        "|---|---|---|---|---|",
    ]
    for _, priority, sla, _ in PRIORITY_MATRIX:
        lines.append(
            f"| {priority} | {sla} | {count(mock_results, 'priority', priority)} "
            f"| {count(trivy_results, 'priority', priority)} | {count(trivy_enriched, 'priority', priority)} |"
        )
    lines += [
        f"| **Total** | | {len(mock_results)} | {len(trivy_results)} | {total} |",
        "",
        "## 2. Métadonnées absentes d'un scanner SCA brut",
        "",
        "| Métadonnée | Mock | Trivy (brut) | Trivy (enrichi) |",
        "|---|---|---|---|",
        "| Contexte de l'actif | Fourni pour chaque actif (3 niveaux) | Absent | Par défaut `INTERNET_FACING_CRITICAL` (API publique) |",
        f"| CISA KEV | Fourni | Absent | Catalogue officiel vérifié le {KEV_CHECK_DATE} : "
        f"{count(trivy_enriched, 'exploitability', 'CISA_KEV_EXPLOITED')} / {total} listées |",
        f"| Atteignabilité (reachability) | Fourni | Absent | Imports + dépendances vérifiés : "
        f"{count(trivy_enriched, 'exploitability', 'UNREACHABLE')} / {total} non atteignables |",
        "",
        "## 3. Classement détaillé — Mock (`vuln_export.json`)",
        "",
        *ranking_table(mock_results),
        "",
        "## 4. Classement détaillé — Trivy (enrichi)",
        "",
        *ranking_table(trivy_enriched),
        "",
        "## 5. Preuves d'atteignabilité",
        "",
        "Vérifié avec ces deux commandes :",
        "",
        "```bash",
        "# 1. L'application importe-t-elle le paquet ?",
        "grep -n \"import\" app/*.py",
        "# 2. Une dépendance de l'application utilise-t-elle le paquet ? (champ Required-by)",
        "uv pip show requests urllib3 jinja2 python-multipart pytest | grep -E \"^(Name|Required-by)\"",
        "```",
        "",
        "Résultat : aucun des paquets n'est importé par `app/`. `Required-by` est vide, sauf `urllib3` "
        "(requis par `requests`, lui-même jamais utilisé). `python-multipart` est gardé par prudence : "
        "FastAPI le charge dès qu'une route reçoit un formulaire.",
        "",
        "Paquets classés non atteignables :",
        "",
    ]
    for package, reason in REACHABILITY_OVERRIDES.items():
        lines.append(f"- `{package}` : {reason}")

    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    mock_raw = load_mock_vulnerabilities(MOCK_INPUT_FILE)
    mock_results = [evaluate_vulnerability(v) for v in mock_raw]
    mock_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    trivy_raw = parse_trivy_report(TRIVY_JSON_FILE, TRIVY_SARIF_FILE)
    trivy_results = [evaluate_vulnerability(v) for v in trivy_raw]
    trivy_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    print(f"\n[Mock]            {len(mock_results)} vulnérabilités triées.")
    print(f"[Trivy brut]      {len(trivy_results)} vulnérabilités SCA réelles triées.")

    enriched_results = [evaluate_vulnerability(v) for v in enrich_trivy_findings(trivy_raw)]
    enriched_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)
    print(f"[Trivy enrichi]   {len(enriched_results)} vulnérabilités re-notées avec le contexte réel (KEV + atteignabilité).")

    generate_markdown_report(mock_results, trivy_results, enriched_results, OUTPUT_REPORT)
    print(f"\nRapport comparatif généré : {OUTPUT_REPORT}")


if __name__ == "__main__":
    main()
