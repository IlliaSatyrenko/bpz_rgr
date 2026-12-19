"""Калькулятор базової оцінки CVSS v3.1 (за специфікацією FIRST)."""

from __future__ import annotations

import math
import sys

AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC_WEIGHTS = {"L": 0.77, "H": 0.44}
PR_WEIGHTS_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_WEIGHTS_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
UI_WEIGHTS = {"N": 0.85, "R": 0.62}
CIA_WEIGHTS = {"N": 0.00, "L": 0.22, "H": 0.56}


def roundup(value: float) -> float:
    """Округлення вгору до 1 десяткового знака за специфікацією CVSS v3.1."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def parse_vector(vector: str) -> dict[str, str]:
    """Розбирає рядок вектора CVSS:3.1/... у словник метрик."""
    if not vector.startswith("CVSS:3.1/"):
        raise ValueError(f"Очікується префікс CVSS:3.1/, отримано: {vector}")
    parts = vector.split("/")[1:]
    metrics: dict[str, str] = {}
    for part in parts:
        if ":" not in part:
            raise ValueError(f"Некоректний сегмент метрики: {part}")
        key, val = part.split(":", 1)
        metrics[key] = val
    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    missing = required - set(metrics.keys())
    if missing:
        raise ValueError(f"Відсутні обов'язкові метрики: {sorted(missing)}")
    return metrics


def base_score(vector: str) -> float:
    """Обчислює базову оцінку CVSS v3.1 (0.0-10.0)."""
    m = parse_vector(vector)
    scope = m["S"]
    if scope not in ("U", "C"):
        raise ValueError(f"Невідоме значення Scope: {scope}")

    av = AV_WEIGHTS[m["AV"]]
    ac = AC_WEIGHTS[m["AC"]]
    pr = (PR_WEIGHTS_CHANGED if scope == "C" else PR_WEIGHTS_UNCHANGED)[m["PR"]]
    ui = UI_WEIGHTS[m["UI"]]

    c = CIA_WEIGHTS[m["C"]]
    i = CIA_WEIGHTS[m["I"]]
    a = CIA_WEIGHTS[m["A"]]

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if iss <= 0.0:
        return 0.0

    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0.0:
        return 0.0

    if scope == "U":
        raw = min(impact + exploitability, 10.0)
    else:
        raw = min(1.08 * (impact + exploitability), 10.0)

    return roundup(raw)


def severity(score: float) -> str:
    """Перетворює числову оцінку CVSS v3.1 у якісний рівень ризику."""
    if score == 0.0:
        return "немає"
    if score <= 3.9:
        return "низький"
    if score <= 6.9:
        return "середній"
    if score <= 8.9:
        return "високий"
    return "критичний"


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("Використання: python tools/cvss.py <VECTOR_CVSS_3_1>")
        return 1
    vector = argv[1]
    score = base_score(vector)
    print(f"{vector}\nбазова оцінка: {score:.1f} ({severity(score)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
