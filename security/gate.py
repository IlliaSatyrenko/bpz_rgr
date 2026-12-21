"""Критерій проходження (Quality Gate) для автоматизованого контролю захищеності Vulnerable Flask App (we45)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path


def load_json(path: Path, default):
    if not path.exists():
        return default
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return default
    return json.loads(raw)


def count_bandit_high(report: dict) -> int:
    return sum(1 for item in report.get("results", []) if item.get("issue_severity") == "HIGH")


def count_semgrep_errors(report: dict) -> int:
    return sum(
        1
        for item in report.get("results", [])
        if item.get("extra", {}).get("severity", "").upper() == "ERROR"
    )


def count_vulnerable_deps(report: dict) -> int:
    return sum(1 for dep in report.get("dependencies", []) if dep.get("vulns"))


def count_gitleaks(report) -> int:
    return len(report) if isinstance(report, list) else 0


def evaluate_gate(reports_dir: Path) -> tuple[int, list[str]]:
    max_bandit_high = int(os.environ.get("MAX_BANDIT_HIGH", "0"))
    bandit_report = load_json(reports_dir / "bandit.json", {"results": []})
    semgrep_path = reports_dir / "semgrep_with_custom.json"
    if not semgrep_path.exists():
        semgrep_path = reports_dir / "semgrep.json"
    semgrep_report = load_json(semgrep_path, {"results": []})
    pip_audit_report = load_json(reports_dir / "pip-audit.json", {"dependencies": []})
    gitleaks_report = load_json(reports_dir / "gitleaks.json", [])

    high_bandit = count_bandit_high(bandit_report)
    semgrep_errors = count_semgrep_errors(semgrep_report)
    vuln_deps = count_vulnerable_deps(pip_audit_report)
    secrets_found = count_gitleaks(gitleaks_report)

    summary = [
        f"Bandit HIGH знахідок: {high_bandit} (поріг <= {max_bandit_high})",
        f"Semgrep ERROR знахідок (з власними правилами): {semgrep_errors} (поріг == 0)",
        f"pip-audit вразливих залежностей: {vuln_deps} (поріг == 0)",
        f"Gitleaks знайдених секретів: {secrets_found} (поріг == 0)",
    ]

    reasons = []
    if high_bandit > max_bandit_high:
        reasons.append(f"::error::Quality gate: виявлено {high_bandit} HIGH знахідок Bandit")
    if semgrep_errors > 0:
        reasons.append(f"::error::Quality gate: виявлено {semgrep_errors} ERROR знахідок Semgrep")
    if vuln_deps > 0:
        reasons.append(f"::error::Quality gate: виявлено {vuln_deps} вразливих залежностей pip-audit")
    if secrets_found > 0:
        reasons.append(f"::error::Quality gate: виявлено {secrets_found} секретів Gitleaks")

    if reasons:
        return 1, summary + reasons
    return 0, summary + ["Quality gate: пройдено"]


def main() -> int:
    parser = argparse.ArgumentParser(description="Перевірка Quality Gate за звітами SAST/SCA/Secrets")
    parser.add_argument("--reports-dir", required=True, help="Шлях до каталогу зі звітами JSON")
    args = parser.parse_args()

    code, lines = evaluate_gate(Path(args.reports_dir))
    for line in lines:
        print(line)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
