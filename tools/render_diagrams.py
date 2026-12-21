"""Генерація PNG-діаграм для звіту РГР (we45/Vulnerable-Flask-App, Варіант 17).

Усі числові показники на before_after_metrics.png зчитуються безпосередньо
з reports/before/*.json, reports/after/*.json та evidence/*, щоб гарантувати
100% узгодженість між звітами сканерів, текстом звіту і діаграмою.
"""

from __future__ import annotations

import json
from pathlib import Path
import re

import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import FancyBboxPatch, Rectangle

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "docs" / "diagrams"


def _draw_entity(ax, x, y, w, h, text, facecolor="#e2e8f0", edgecolor="#1e293b", fontsize=8.4):
    """Зовнішня сутність DFD: прямокутник із потовщеною рамкою."""
    rect = Rectangle((x, y), w, h, facecolor=facecolor, edgecolor=edgecolor, linewidth=2.2, zorder=3)
    ax.add_patch(rect)
    ax.text(
        x + w / 2,
        y + h / 2,
        text,
        ha="center",
        va="center",
        fontsize=fontsize,
        fontweight="bold",
        color="#0f172a",
        zorder=4,
    )


def _draw_process(ax, x, y, w, h, text, facecolor="#dbeafe", edgecolor="#1d4ed8", fontsize=8.0, fontweight="normal"):
    """Процес DFD: заокруглений прямокутник."""
    box = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.005,rounding_size=0.016",
        facecolor=facecolor,
        edgecolor=edgecolor,
        linewidth=1.6,
        zorder=3,
    )
    ax.add_patch(box)
    ax.text(
        x + w / 2,
        y + h / 2,
        text,
        ha="center",
        va="center",
        fontsize=fontsize,
        fontweight=fontweight,
        color="#0f172a",
        zorder=4,
    )


def _draw_datastore(ax, x, y, w, h, text, facecolor="#dcfce7", edgecolor="#15803d", fontsize=7.8):
    """Сховище даних DFD: класичний символ із двома паралельними горизонтальними лініями."""
    fill = Rectangle((x, y), w, h, facecolor=facecolor, edgecolor="none", zorder=3)
    ax.add_patch(fill)
    ax.add_line(Line2D([x, x + w], [y + h, y + h], color=edgecolor, linewidth=2.0, zorder=4))
    ax.add_line(Line2D([x, x + w], [y, y], color=edgecolor, linewidth=2.0, zorder=4))
    ax.add_line(Line2D([x, x], [y, y + h], color=edgecolor, linewidth=1.2, zorder=4))
    ax.add_line(Line2D([x + 0.015, x + 0.015], [y, y + h], color=edgecolor, linewidth=1.2, zorder=4))
    ax.text(
        x + (w + 0.015) / 2,
        y + h / 2,
        text,
        ha="center",
        va="center",
        fontsize=fontsize,
        color="#0f172a",
        zorder=4,
    )


def _draw_tree_box(ax, x, y, w, h, text, facecolor="#ffffff", edgecolor="#1e293b", fontsize=7.9, fontweight="normal"):
    box = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.004,rounding_size=0.014",
        facecolor=facecolor,
        edgecolor=edgecolor,
        linewidth=1.5,
        zorder=3,
    )
    ax.add_patch(box)
    ax.text(
        x + w / 2,
        y + h / 2,
        text,
        ha="center",
        va="center",
        fontsize=fontsize,
        fontweight=fontweight,
        color="#0f172a",
        zorder=4,
    )


def _draw_arrow(ax, x1, y1, x2, y2, label="", color="#334155", rad=0.0, label_pos=None, fontsize=6.6):
    ax.annotate(
        "",
        xy=(x2, y2),
        xytext=(x1, y1),
        arrowprops=dict(arrowstyle="-|>", color=color, lw=1.35, connectionstyle=f"arc3,rad={rad}", shrinkA=2, shrinkB=2),
        zorder=2,
    )
    if label:
        lx, ly = label_pos if label_pos is not None else ((x1 + x2) / 2, (y1 + y2) / 2)
        ax.text(
            lx,
            ly,
            label,
            ha="center",
            va="center",
            fontsize=fontsize,
            color="#0f172a",
            bbox=dict(boxstyle="round,pad=0.14", facecolor="#ffffff", edgecolor="#cbd5e1", linewidth=0.5, alpha=0.95),
            zorder=5,
        )


def render_dfd() -> None:
    fig, ax = plt.subplots(figsize=(16.2, 9.2), dpi=180)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    ax.text(
        0.5,
        0.962,
        "DFD вебзастосунку we45/Vulnerable-Flask-App (Варіант 17, ізольований стенд)",
        ha="center",
        va="center",
        fontsize=13.5,
        fontweight="bold",
        color="#0f172a",
    )

    # Межі довіри TB0, TB1, TB2
    tb0 = FancyBboxPatch(
        (0.185, 0.30), 0.145, 0.43,
        boxstyle="round,pad=0.006",
        facecolor="#fefce8", edgecolor="#ca8a04", linewidth=1.8, linestyle="--", zorder=1,
    )
    tb1 = FancyBboxPatch(
        (0.365, 0.12), 0.38, 0.78,
        boxstyle="round,pad=0.008",
        facecolor="#eff6ff", edgecolor="#2563eb", linewidth=1.8, linestyle="--", zorder=1,
    )
    tb2 = FancyBboxPatch(
        (0.775, 0.12), 0.205, 0.78,
        boxstyle="round,pad=0.008",
        facecolor="#f0fdf4", edgecolor="#16a34a", linewidth=1.8, linestyle="--", zorder=1,
    )
    ax.add_patch(tb0)
    ax.add_patch(tb1)
    ax.add_patch(tb2)

    ax.text(0.2575, 0.706, "TB0: Хост ->\nbpz-ingress", ha="center", va="center", fontsize=8.4, fontweight="bold", color="#a16207")
    ax.text(0.555, 0.876, "TB1: Ізольована мережа bpz-isolated (internal: true)", ha="center", va="center", fontsize=9.1, fontweight="bold", color="#1d4ed8")
    ax.text(0.8775, 0.876, "TB2: Локальне сховище\nконтейнера", ha="center", va="center", fontsize=8.6, fontweight="bold", color="#15803d")

    # 1. Зовнішні сутності
    _draw_entity(ax, 0.018, 0.61, 0.125, 0.135, "E1:\nКористувач /\nАдміністратор", fontsize=8.1)
    _draw_entity(ax, 0.018, 0.27, 0.125, 0.135, "E2:\nПорушник", facecolor="#fee2e2", edgecolor="#b91c1c", fontsize=8.3)

    # 2. Процеси P0..P4
    _draw_process(ax, 0.202, 0.43, 0.111, 0.17, "P0:\nTCP-proxy\nalpine/socat\n127.0.0.1:5050", facecolor="#fef9c3", edgecolor="#a16207", fontsize=7.6, fontweight="bold")
    _draw_process(ax, 0.388, 0.43, 0.138, 0.18, "P1:\nМаршрутизація HTTP\nTornado / Gunicorn\n(/, 404, auth)", fontsize=7.6, fontweight="bold")
    _draw_process(ax, 0.568, 0.68, 0.155, 0.13, "P2:\nАвтентифікація\nта JWT\n(/login, /register/*)", fontsize=7.6)
    _draw_process(ax, 0.568, 0.44, 0.155, 0.15, "P3:\nAPI клієнтів\nта пошук (/get,\n/fetch/customer, /search)", fontsize=7.3)
    _draw_process(ax, 0.568, 0.18, 0.155, 0.15, "P4:\nОбробка файлів\n(/yaml_hammer,\n/xxe_uploader)", fontsize=7.5)

    # 3. Сховища D1, D2
    _draw_datastore(ax, 0.793, 0.54, 0.170, 0.16, "D1:\nSQLite test.db / app.db\n(user, customer,\naudit_log)", fontsize=7.6)
    _draw_datastore(ax, 0.793, 0.19, 0.170, 0.135, "D2:\nКаталог /apps/Files/\n(YAML / DOCX)", fontsize=7.6)

    # Усі 14 потоків F1..F14 (відповідно до docs/dfd.mmd)
    _draw_arrow(ax, 0.143, 0.695, 0.202, 0.565, "F1: HTTP + JWT", label_pos=(0.166, 0.662))
    _draw_arrow(ax, 0.202, 0.525, 0.143, 0.642, "F13: Відповідь", color="#1d4ed8", rad=0.14, label_pos=(0.162, 0.556))
    _draw_arrow(ax, 0.143, 0.34, 0.202, 0.465, "F2: Атакуючі\nHTTP-запити", color="#b91c1c", label_pos=(0.157, 0.415))

    _draw_arrow(ax, 0.313, 0.545, 0.388, 0.545, "F3: TCP:5050", label_pos=(0.350, 0.580))
    _draw_arrow(ax, 0.388, 0.490, 0.313, 0.490, "F14: HTTP-відповідь", color="#1d4ed8", label_pos=(0.350, 0.454))

    _draw_arrow(ax, 0.526, 0.585, 0.568, 0.72, "F4: Вхід /\nреєстрація", label_pos=(0.538, 0.678))
    _draw_arrow(ax, 0.723, 0.745, 0.793, 0.665, "F5: Читання /\nзапис user", label_pos=(0.761, 0.740))

    _draw_arrow(ax, 0.526, 0.540, 0.568, 0.540, "F6: Запит", label_pos=(0.547, 0.566))
    _draw_arrow(ax, 0.568, 0.485, 0.526, 0.485, "F9: JSON", color="#1d4ed8", label_pos=(0.547, 0.458))

    _draw_arrow(ax, 0.723, 0.555, 0.793, 0.605, "F7: SQL-запит", label_pos=(0.759, 0.607))
    _draw_arrow(ax, 0.793, 0.560, 0.723, 0.510, "F8: Рядки БД", color="#15803d", rad=-0.08, label_pos=(0.760, 0.510))

    _draw_arrow(ax, 0.526, 0.445, 0.568, 0.285, "F10: Файл", label_pos=(0.545, 0.380))
    _draw_arrow(ax, 0.568, 0.230, 0.490, 0.430, "F12: Результат\nYAML/XML", color="#1d4ed8", rad=-0.16, label_pos=(0.485, 0.280))

    _draw_arrow(ax, 0.723, 0.255, 0.793, 0.255, "F11: Збереження /\nчитання файлу", label_pos=(0.759, 0.296))

    # Легенда
    leg_y = 0.048
    _draw_entity(ax, 0.14, leg_y, 0.038, 0.036, "", fontsize=6)
    ax.text(0.188, leg_y + 0.018, "Зовнішня сутність (E1, E2)", va="center", fontsize=8.3, color="#1e293b")
    _draw_process(ax, 0.355, leg_y, 0.038, 0.036, "", fontsize=6)
    ax.text(0.403, leg_y + 0.018, "Процес (P0-P4)", va="center", fontsize=8.3, color="#1e293b")
    _draw_datastore(ax, 0.515, leg_y, 0.043, 0.036, "", fontsize=6)
    ax.text(0.568, leg_y + 0.018, "Сховище даних (D1, D2)", va="center", fontsize=8.3, color="#1e293b")
    ax.add_line(Line2D([0.725, 0.768], [leg_y + 0.018, leg_y + 0.018], color="#2563eb", linewidth=1.8, linestyle="--"))
    ax.text(0.778, leg_y + 0.018, "Межа довіри (TB0-TB2)", va="center", fontsize=8.3, color="#1e293b")

    fig.tight_layout()
    fig.savefig(OUT_DIR / "dfd.png", dpi=180, bbox_inches="tight", pad_inches=0.15)
    plt.close(fig)


def render_attack_tree() -> None:
    fig, ax = plt.subplots(figsize=(15.5, 8.8), dpi=180)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    ax.text(
        0.5,
        0.96,
        "Дерево атак для підтверджених загроз we45/Vulnerable-Flask-App (CVSS до 9.8 Critical)",
        ha="center",
        va="center",
        fontsize=13.2,
        fontweight="bold",
        color="#0f172a",
    )

    _draw_tree_box(
        ax, 0.20, 0.805, 0.60, 0.105,
        "МЕТА: Компрометація даних клієнтів (ccn, паролі) або\n"
        "віддалене виконання коду (RCE) у Vulnerable Flask App (we45)  [OR]",
        facecolor="#fee2e2", edgecolor="#991b1b", fontsize=9.1, fontweight="bold",
    )

    _draw_tree_box(
        ax, 0.025, 0.60, 0.37, 0.10,
        "OR-1: Обхід контролю доступу та JWT\n(профіль варіанта 17)  [OR]",
        facecolor="#ffedd5", edgecolor="#c2410c", fontsize=8.5, fontweight="bold",
    )
    _draw_tree_box(
        ax, 0.425, 0.60, 0.295, 0.10,
        "OR-2: Виконання коду (RCE)\nта ін'єкція шаблонів (SSTI)  [OR]",
        facecolor="#fef3c7", edgecolor="#b45309", fontsize=8.5, fontweight="bold",
    )
    _draw_tree_box(
        ax, 0.750, 0.60, 0.225, 0.10,
        "OR-3: SQL-ін'єкція\nта вивантаження БД  [OR]",
        facecolor="#ede9fe", edgecolor="#6d28d9", fontsize=8.5, fontweight="bold",
    )

    _draw_arrow(ax, 0.36, 0.805, 0.21, 0.705)
    _draw_arrow(ax, 0.50, 0.805, 0.572, 0.705)
    _draw_arrow(ax, 0.64, 0.805, 0.862, 0.705)

    # Листя OR-1
    _draw_tree_box(
        ax, 0.025, 0.24, 0.115, 0.215,
        "VULN-01\n(CWE-347, 639)\n\nНепідписаний\nJWT alg=none\nчерез verify=False\nGET /get/1 ->\n200 OK (cc_num)",
        facecolor="#dcfce7", edgecolor="#15803d", fontsize=7.2,
    )
    _draw_tree_box(
        ax, 0.153, 0.24, 0.115, 0.215,
        "VULN-02\n(CWE-639)\n\nГоризонтальний\nIDOR без owner_id\nGET /get/2 та\nPOST /fetch/\ncustomer {id:2}",
        facecolor="#dcfce7", edgecolor="#15803d", fontsize=7.2,
    )
    _draw_tree_box(
        ax, 0.281, 0.24, 0.115, 0.215,
        "VULN-03\n(CWE-798)\n\nПідробка HS256\nJWT із ключем\n'secret' (рядок 26)\nPOST /fetch/\ncustomer {id:1}",
        facecolor="#dcfce7", edgecolor="#15803d", fontsize=7.2,
    )
    _draw_arrow(ax, 0.12, 0.60, 0.082, 0.46)
    _draw_arrow(ax, 0.21, 0.60, 0.210, 0.46)
    _draw_arrow(ax, 0.30, 0.60, 0.338, 0.46)

    # Листя OR-2
    _draw_tree_box(
        ax, 0.425, 0.24, 0.140, 0.215,
        "VULN-04\n(CWE-306, 502)\n\nАнонімний POST\n/yaml_hammer:\nyaml.load() з\nsubprocess.\ncheck_output(['id'])\n-> uid=0(root)",
        facecolor="#dcfce7", edgecolor="#15803d", fontsize=7.1,
    )
    _draw_tree_box(
        ax, 0.580, 0.24, 0.140, 0.215,
        "VULN-06\n(CWE-1336)\n\nSSTI у 404/search:\nrender_template_\nstring() з dir/locals\nGET /{{config}} ->\nвитік усіх секретів\n(можливе RCE)",
        facecolor="#dcfce7", edgecolor="#15803d", fontsize=7.1,
    )
    _draw_arrow(ax, 0.52, 0.60, 0.495, 0.46)
    _draw_arrow(ax, 0.62, 0.60, 0.650, 0.46)

    # Листя OR-3
    _draw_tree_box(
        ax, 0.750, 0.24, 0.225, 0.215,
        "VULN-05 (CWE-89)\n\nSQL-ін'єкція в POST /search\n(%s форматування рядка 261):\n' UNION SELECT username,\npassword, 'x' FROM user --\n-> [[\"admin\", \"admin123\", \"x\"]]\n+ повний доступ до customer.ccn",
        facecolor="#dcfce7", edgecolor="#15803d", fontsize=7.2,
    )
    _draw_arrow(ax, 0.862, 0.60, 0.862, 0.46)

    # Контрзаходи
    _draw_tree_box(
        ax, 0.025, 0.045, 0.95, 0.115,
        "Контрзаходи vulnerable_flask_app_after (перекривають усі 3 гілки):\n"
        "OR-1: verify_jwt (HS256 + require claims) + _authorize_customer (owner_id/role) + secrets.token_hex(32) з .env / --preload.\n"
        "OR-2: @admin_required + yaml.safe_load + defusedxml + USER appuser (UID 10001) + відмова від render_template_string.\n"
        "OR-3: Параметризований ORM-запит Customer.query.filter_by(username=..., owner_id=...) + scrypt + маскування ccn.",
        facecolor="#e0f2fe", edgecolor="#0369a1", fontsize=8.2, fontweight="bold",
    )

    fig.tight_layout()
    fig.savefig(OUT_DIR / "attack_tree.png", dpi=180, bbox_inches="tight", pad_inches=0.15)
    plt.close(fig)


def _read_metrics(state: str) -> tuple[int, int, int, int, int, int]:
    rdir = ROOT / "reports" / state
    edir = ROOT / "evidence" / state

    bandit = json.loads((rdir / "bandit.json").read_text(encoding="utf-8"))
    bandit_hm = sum(1 for r in bandit.get("results", []) if r.get("issue_severity") in ("HIGH", "MEDIUM"))

    semgrep = json.loads((rdir / "semgrep_with_custom.json").read_text(encoding="utf-8"))
    semgrep_err = sum(1 for r in semgrep.get("results", []) if r.get("extra", {}).get("severity", "").upper() == "ERROR")

    pa = json.loads((rdir / "pip-audit.json").read_text(encoding="utf-8"))
    cve_cnt = sum(len(d.get("vulns", [])) for d in pa.get("dependencies", []))

    gl = json.loads((rdir / "gitleaks.json").read_text(encoding="utf-8"))
    gl_cnt = len(gl) if isinstance(gl, list) else 0

    pytest_txt = (edir / f"pytest_{state}.txt").read_text(encoding="utf-8", errors="replace")
    m_fail = re.search(r"(\d+)\s+failed", pytest_txt)
    failed_tests = int(m_fail.group(1)) if m_fail else 0

    poc = json.loads((edir / "poc_output.json").read_text(encoding="utf-8"))
    exploited_poc = sum(1 for k, v in poc.items() if k.startswith("VULN-") and v.get("exploited"))

    return bandit_hm, semgrep_err, cve_cnt, gl_cnt, failed_tests, exploited_poc


def render_before_after_metrics() -> None:
    categories = [
        "Bandit\n(HIGH+MED)",
        "Semgrep\n(ERROR)",
        "pip-audit\n(CVE пакетів)",
        "Gitleaks\n(generic)",
        "Провалені\nтести pytest",
        "Експлуатовані\nPoC (із 6)",
    ]
    before_vals = list(_read_metrics("before"))
    after_vals = list(_read_metrics("after"))

    x = list(range(len(categories)))
    width = 0.36

    fig, ax = plt.subplots(figsize=(11.8, 5.8), dpi=180)
    bars1 = ax.bar([i - width / 2 for i in x], before_vals, width, label="До виправлення (vulnerable_flask_app_before)", color="#ef4444")
    bars2 = ax.bar([i + width / 2 for i in x], after_vals, width, label="Після виправлення (vulnerable_flask_app_after)", color="#22c55e")

    ax.set_ylabel("Кількість проблем / провалів", fontsize=10.5)
    ax.set_title("Порівняння результатів аудиту we45/Vulnerable-Flask-App (До vs Після)", fontsize=12.2, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(categories, fontsize=9.5)
    ymax = max(max(before_vals), max(after_vals), 10)
    ax.set_ylim(0, ymax * 1.16)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(loc="upper right", fontsize=9.3)

    for bar in bars1 + bars2:
        h = bar.get_height()
        ax.annotate(
            f"{int(h)}",
            xy=(bar.get_x() + bar.get_width() / 2, h),
            xytext=(0, 3),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=9.3,
            fontweight="bold",
        )

    fig.tight_layout()
    fig.savefig(OUT_DIR / "before_after_metrics.png", dpi=180, bbox_inches="tight", pad_inches=0.12)
    plt.close(fig)
    print(f"Metrics BEFORE: {before_vals} | AFTER: {after_vals}")


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    render_dfd()
    render_attack_tree()
    render_before_after_metrics()
    print("Generated diagrams in:", OUT_DIR)


if __name__ == "__main__":
    main()
