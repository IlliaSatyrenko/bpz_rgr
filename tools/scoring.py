"""Batch CVSS v3.1 scoring for all STRIDE threats & confirmed vulnerabilities
of we45/Vulnerable-Flask-App (Variant 17: Access Control & IDOR).
"""

from __future__ import annotations

import json
from pathlib import Path

from cvss import base_score, severity

ROOT = Path(__file__).resolve().parent.parent
OUT_JSON = ROOT / "docs" / "cvss_scores.json"

# 22 STRIDE threats matching docs/threat_model.md 1-to-1
# Covers EVERY element (P0..P4, D1, D2) and EVERY flow (F1..F14) of DFD
STRIDE_VECTORS: dict[str, str] = {
    "T-01": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # S | P2 | F4: Forged HS256 JWT via 'secret' (VULN-03)
    "T-02": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # S | P3 | F6: Unsigned alg=none JWT (VULN-01)
    "T-03": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",  # S | P0 | F1-F3: Missing TLS/mTLS on alpine/socat proxy
    "T-04": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # T | P4, D2 | F3, F10, F11: Unsafe yaml.load() (VULN-04)
    "T-05": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # E | P4 | F10-F12: Unauth RCE as root /yaml_hammer (VULN-04)
    "T-06": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",  # I | P3, D1 | F6-F9: IDOR /get & /fetch/customer (VULN-02)
    "T-07": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",  # T | P3, D1 | F7: SQLi in /search (VULN-05)
    "T-08": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # E | P1, P4 | F10, F11: Missing RBAC on /yaml* & /xxe*
    "T-09": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",  # I | P1 | F1-F3, F14: app.url_map disclosure on GET /
    "T-10": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",  # I | P1 | F13, F14: SSTI {{config}} leak (VULN-06)
    "T-11": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",  # D | P0, P1 | F1-F3, F13, F14: No rate limiting
    "T-12": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",  # R | P2, P3 | F4, F6: Missing AuditLog auth/access events
    "T-13": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",  # D | P3, D1 | F7, F8: SQLite locking / heavy SQL DoS
    "T-14": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",  # R | P0 | F1-F3, F13, F14: Loss of client IP behind L4 socat
    "T-15": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",  # T | P2, D1 | F4, F5: Weak validation /register/*, MD5
    "T-16": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",  # R | P4, D2 | F10, F11: Anonymous YAML/DOCX upload, no audit
    "T-17": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",  # T | D2 | F11: Predictable filenames random.randint(1,100)
    "T-18": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",  # I | P4, D2 | F10-F12: Unauth XXE via .docx / lxml 4.2.1
    "T-19": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # E | P1 | F3, F14: SSTI dir/help/locals -> RCE (VULN-06)
    "T-20": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",  # D | P4, D2 | F10-F12: Unbounded uploads / ZIP-XML bomb
    "T-21": "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H",  # E | P1-P4 | F3-F12: Running container as root (CWE-250)
    "T-22": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",  # I | D1, P3 | F5, F8, F9: Plaintext admin123 & full CCN
}

CONFIRMED_VULNS: dict[str, dict[str, str]] = {
    "VULN-01": {"cwe": "CWE-347, CWE-639", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    "VULN-02": {"cwe": "CWE-639", "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"},
    "VULN-03": {"cwe": "CWE-798", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "VULN-04": {"cwe": "CWE-306, CWE-502", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "VULN-05": {"cwe": "CWE-89", "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"},
    "VULN-06": {"cwe": "CWE-1336", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
}


def main() -> None:
    stride_scores = {}
    for tid, vec in STRIDE_VECTORS.items():
        sc = base_score(vec)
        stride_scores[tid] = {"vector": vec, "score": sc, "severity": severity(sc)}

    vuln_scores = {}
    for vid, info in CONFIRMED_VULNS.items():
        sc = base_score(info["vector"])
        vuln_scores[vid] = {
            "cwe": info["cwe"],
            "vector": info["vector"],
            "score": sc,
            "severity": severity(sc),
        }

    high_crit = sum(1 for v in stride_scores.values() if v["score"] >= 7.0)
    payload = {
        "stride_threats": stride_scores,
        "confirmed_vulnerabilities": vuln_scores,
        "summary": {
            "total_stride_threats": len(stride_scores),
            "high_or_critical_count": high_crit,
            "high_or_critical_pct": round(high_crit / len(stride_scores) * 100.0, 1),
        },
    }
    OUT_JSON.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Saved {OUT_JSON}: {len(stride_scores)} threats, {high_crit} >= 7.0 ({payload['summary']['high_or_critical_pct']}%)")


if __name__ == "__main__":
    main()
