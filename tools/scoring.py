"""Пакетний розрахунок оцінок CVSS v3.1 для lab05_vulnapp ("Документообіг", Варіант 17)."""

from __future__ import annotations

import json
from pathlib import Path

from cvss import base_score, severity

STRIDE_THREATS = {
    "T-01": {
        "title": "Підробка сесійної cookie Flask через жорстко закодований SECRET_KEY (/login, В1)",
        "category": "Spoofing",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    "T-02": {
        "title": "Обхід автентифікації через SQL-ін'єкцію у /login (В2, CWE-89)",
        "category": "Spoofing",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    },
    "T-03": {
        "title": "Фіксація сесії та слабкий MD5-хеш паролів без солі (CWE-384, В4/CWE-916)",
        "category": "Spoofing",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:L/A:N",
    },
    "T-04": {
        "title": "CSRF-атака на зміну профілю або підвищення ролі у POST /profile (В8, CWE-352)",
        "category": "Tampering",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
    },
    "T-05": {
        "title": "Відображений та збережений XSS у /search та /comment/<id> (В6, В7, CWE-79)",
        "category": "Tampering",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
    },
    "T-06": {
        "title": "Небезпечна десеріалізація cookie prefs через pickle.loads (В11, CWE-502)",
        "category": "Tampering",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    "T-07": {
        "title": "Відмова від авторства несанкціонованого доступу через відсутність аудиту читання документів",
        "category": "Repudiation",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
    },
    "T-08": {
        "title": "Горизонтальний IDOR: читання чужого конфіденційного документа /document/8 (В5, CWE-639)",
        "category": "Information disclosure",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    },
    "T-09": {
        "title": "Обхід каталогів (Path Traversal) у /download?name=../../etc/passwd (В9, CWE-22)",
        "category": "Information disclosure",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    },
    "T-10": {
        "title": "Розкриття бази користувачів і MD5-хешів на відкритому /admin/users (В12, CWE-862)",
        "category": "Information disclosure",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    },
    "T-11": {
        "title": "SSRF у /fetch?url=http://internal:5001/secret та витік SQL-помилки в /login (В10, В3)",
        "category": "Information disclosure",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
    },
    "T-12": {
        "title": "Блокування чи вичерпання ресурсів БД через відсутність rate limiting на /login і /fetch",
        "category": "Denial of service",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
    },
    "T-13": {
        "title": "Підвищення привілеїв через відсутність перевірки ролі на /admin/users/<uid>/role (В12, CWE-862)",
        "category": "Elevation of privilege",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    "T-14": {
        "title": "Неавторизована ін'єкція команд ОС у /admin/ping (shell=True) (В13, CWE-862/CWE-78)",
        "category": "Elevation of privilege",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    "T-15": {
        "title": "Запуск процесу Flask від імені root у контейнері bpz-vulnapp",
        "category": "Elevation of privilege",
        "vector": "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H",
    },
}

CONFIRMED_VULNS = {
    "VULN-01": {
        "marker": "ВРАЗЛИВІСТЬ 5",
        "cwe": "CWE-639",
        "title": "Горизонтальний IDOR у /document/<id> та /api/document/<id>",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    },
    "VULN-02": {
        "marker": "ВРАЗЛИВІСТЬ 12",
        "cwe": "CWE-862",
        "title": "Відсутність контролю доступу на /admin/users та /admin/users/<uid>/role",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    "VULN-03": {
        "marker": "ВРАЗЛИВІСТЬ 9",
        "cwe": "CWE-22",
        "title": "Обхід каталогів (Path Traversal) та відсутність перевірки доступу в /download",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    },
    "VULN-04": {
        "marker": "ВРАЗЛИВІСТЬ 8",
        "cwe": "CWE-352",
        "title": "CSRF та неконтрольоване оновлення ролі у POST /profile",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
    },
    "VULN-05": {
        "marker": "ВРАЗЛИВІСТЬ 1",
        "cwe": "CWE-798 / CWE-565 / CWE-384",
        "title": "Жорстко закодований SECRET_KEY та підробка сесійної cookie адміністратора",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    "VULN-06": {
        "marker": "ВРАЗЛИВІСТЬ 13",
        "cwe": "CWE-862 / CWE-78",
        "title": "Неавторизований доступ до /admin/ping та ін'єкція команд ОС (shell=True)",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
}


def compute_all() -> dict:
    threats_out = {}
    for tid, item in STRIDE_THREATS.items():
        score = base_score(item["vector"])
        threats_out[tid] = {**item, "score": score, "severity": severity(score)}

    vulns_out = {}
    for vid, item in CONFIRMED_VULNS.items():
        score = base_score(item["vector"])
        vulns_out[vid] = {**item, "score": score, "severity": severity(score)}

    return {"stride_threats": threats_out, "confirmed_vulnerabilities": vulns_out}


def main() -> None:
    results = compute_all()
    out_path = Path(__file__).resolve().parent.parent / "docs" / "cvss_scores.json"
    out_path.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")

    print("=== STRIDE THREATS ===")
    for tid, item in results["stride_threats"].items():
        print(f"{tid}: {item['score']:.1f} ({item['severity']}) [{item['category']}] - {item['title']}")

    print("\n=== CONFIRMED VULNERABILITIES (PROFILE 17) ===")
    for vid, item in results["confirmed_vulnerabilities"].items():
        print(f"{vid}: {item['score']:.1f} ({item['severity']}) [{item['marker']} / {item['cwe']}] - {item['title']}")


if __name__ == "__main__":
    main()
