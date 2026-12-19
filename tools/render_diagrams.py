"""Генерація PNG-діаграм для звіту РГР (lab05_vulnapp, Варіант 17).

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


def _draw_entity(ax, x, y, w, h, text, facecolor="#e2e8f0", edgecolor="#1e293b", fontsize=8.8):
    """Зовнішня сутність DFD: чіткий прямокутник із потовщеною рамкою."""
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


def _draw_process(ax, x, y, w, h, text, facecolor="#dbeafe", edgecolor="#1d4ed8", fontsize=8.3, fontweight="normal"):
    """Процес DFD: заокруглений прямокутник."""
    box = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.006,rounding_size=0.018",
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


def _draw_datastore(ax, x, y, w, h, text, facecolor="#dcfce7", edgecolor="#15803d", fontsize=8.0):
    """Сховище даних DFD: класичний символ із двома паралельними горизонтальними лініями."""
    fill = Rectangle((x, y), w, h, facecolor=facecolor, edgecolor="none", zorder=3)
    ax.add_patch(fill)
    ax.add_line(Line2D([x, x + w], [y + h, y + h], color=edgecolor, linewidth=2.0, zorder=4))
    ax.add_line(Line2D([x, x + w], [y, y], color=edgecolor, linewidth=2.0, zorder=4))
    ax.add_line(Line2D([x, x], [y, y + h], color=edgecolor, linewidth=1.2, zorder=4))
    ax.add_line(Line2D([x + 0.016, x + 0.016], [y, y + h], color=edgecolor, linewidth=1.2, zorder=4))
    ax.text(
        x + (w + 0.016) / 2,
        y + h / 2,
        text,
        ha="center",
        va="center",
        fontsize=fontsize,
        color="#0f172a",
        zorder=4,
    )


def _draw_tree_box(ax, x, y, w, h, text, facecolor="#ffffff", edgecolor="#1e293b", fontsize=8.0, fontweight="normal"):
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


def _draw_arrow(ax, x1, y1, x2, y2, label="", color="#334155", rad=0.0, label_pos=None, fontsize=6.9):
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
    fig, ax = plt.subplots(figsize=(15.5, 9.0), dpi=180)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    ax.text(
        0.5,
        0.962,
        "DFD навчального вебзастосунку \"Документообіг\" (lab05_vulnapp, Варіант 17)",
        ha="center",
        va="center",
        fontsize=13.5,
        fontweight="bold",
        color="#0f172a",
    )

    # Межі довіри TB1, TB2, TB3 (чітко розведені, без перекриття підписів)
    tb1 = FancyBboxPatch(
        (0.225, 0.13), 0.445, 0.77,
        boxstyle="round,pad=0.008",
        facecolor="#eff6ff", edgecolor="#2563eb", linewidth=1.8, linestyle="--", zorder=1,
    )
    tb2 = FancyBboxPatch(
        (0.715, 0.49), 0.26, 0.41,
        boxstyle="round,pad=0.008",
        facecolor="#f0fdf4", edgecolor="#16a34a", linewidth=1.8, linestyle="--", zorder=1,
    )
    tb3 = FancyBboxPatch(
        (0.715, 0.13), 0.26, 0.27,
        boxstyle="round,pad=0.008",
        facecolor="#fefce8", edgecolor="#ca8a04", linewidth=1.8, linestyle="--", zorder=1,
    )
    ax.add_patch(tb1)
    ax.add_patch(tb2)
    ax.add_patch(tb3)

    ax.text(0.4475, 0.878, "TB1: Контейнер bpz-vulnapp (127.0.0.1:8080 → 5000)", ha="center", va="center", fontsize=9.3, fontweight="bold", color="#1d4ed8")
    ax.text(0.845, 0.878, "TB2: Локальне сховище контейнера", ha="center", va="center", fontsize=9.3, fontweight="bold", color="#15803d")
    ax.text(0.845, 0.378, "TB3: Ізольована мережа bpz-isolated", ha="center", va="center", fontsize=9.3, fontweight="bold", color="#a16207")

    # 1. Зовнішні сутності (прямокутники)
    _draw_entity(ax, 0.025, 0.62, 0.145, 0.14, "Користувач /\nАдміністратор")
    _draw_entity(ax, 0.025, 0.27, 0.145, 0.14, "Порушник /\nСкомпрометований\nкористувач", facecolor="#fee2e2", edgecolor="#b91c1c")

    # 2. Процеси (заокруглені прямокутники)
    _draw_process(ax, 0.25, 0.45, 0.15, 0.17, "Вебсервер Flask\n/login  /search\n/prefs", fontweight="bold")
    _draw_process(ax, 0.475, 0.68, 0.17, 0.13, "Автентифікація\nта підписані\nсесії Flask")
    _draw_process(ax, 0.475, 0.45, 0.17, 0.14, "Контроль доступу\n/document  /profile\n/admin/*")
    _draw_process(ax, 0.475, 0.19, 0.17, 0.14, "Модуль файлів\n/download та\nHTTP-клієнт /fetch")

    # 3. Сховища даних (класичні відкриті символи DFD)
    _draw_datastore(ax, 0.74, 0.68, 0.21, 0.13, "SQLite БД\ndocflow.db\n(users, documents,\ncomments, audit_log)")
    _draw_datastore(ax, 0.74, 0.515, 0.21, 0.115, "Каталог вкладень\n/app/uploads/")

    # Внутрішня служба в TB3 (процес)
    _draw_process(ax, 0.74, 0.175, 0.21, 0.145, "Внутрішня служба\ninternal:5001/secret\n(без портів на хост)", facecolor="#fef9c3", edgecolor="#a16207")

    # Усі 15 потоків (1..15) відповідно до docs/dfd.mmd
    _draw_arrow(ax, 0.17, 0.70, 0.25, 0.585, "1. HTTP + Cookie", label_pos=(0.198, 0.685))
    _draw_arrow(ax, 0.25, 0.535, 0.17, 0.645, "15. Відповідь +\nSet-Cookie", color="#1d4ed8", rad=0.14, label_pos=(0.195, 0.545))
    _draw_arrow(ax, 0.17, 0.35, 0.25, 0.475, "2. IDOR / SQLi / CSRF\nTraversal / Cookie", color="#b91c1c", label_pos=(0.18, 0.425))

    _draw_arrow(ax, 0.40, 0.59, 0.475, 0.72, "3. Дані входу\nта сесія", label_pos=(0.422, 0.685))
    _draw_arrow(ax, 0.645, 0.75, 0.74, 0.75, "4. users / хеш", label_pos=(0.692, 0.785))

    _draw_arrow(ax, 0.40, 0.545, 0.475, 0.545, "5. Операції", label_pos=(0.438, 0.578))
    _draw_arrow(ax, 0.475, 0.495, 0.40, 0.495, "13. HTML / JSON", color="#1d4ed8", label_pos=(0.438, 0.463))

    _draw_arrow(ax, 0.645, 0.555, 0.74, 0.705, "6. SQL-запити\nй audit_log", label_pos=(0.692, 0.665))
    _draw_arrow(ax, 0.74, 0.685, 0.645, 0.515, "7. Записи БД", color="#15803d", rad=-0.10, label_pos=(0.695, 0.585))

    _draw_arrow(ax, 0.40, 0.46, 0.475, 0.29, "8. ?name / ?url", label_pos=(0.425, 0.39))
    _draw_arrow(ax, 0.475, 0.23, 0.38, 0.45, "14. Файл / текст", color="#1d4ed8", rad=-0.16, label_pos=(0.392, 0.29))

    _draw_arrow(ax, 0.645, 0.31, 0.74, 0.56, "9. Читання файлу", label_pos=(0.692, 0.47))
    _draw_arrow(ax, 0.74, 0.535, 0.645, 0.285, "10. Вміст файлу", color="#15803d", rad=-0.11, label_pos=(0.692, 0.422))

    _draw_arrow(ax, 0.645, 0.245, 0.74, 0.245, "11. SSRF запит", color="#b45309", label_pos=(0.692, 0.278))
    _draw_arrow(ax, 0.74, 0.205, 0.645, 0.205, "12. Відповідь\ninternal", color="#a16207", label_pos=(0.692, 0.165))

    # Легенда типів елементів DFD
    leg_y = 0.052
    _draw_entity(ax, 0.14, leg_y, 0.04, 0.036, "", fontsize=6)
    ax.text(0.19, leg_y + 0.018, "Зовнішня сутність", va="center", fontsize=8.5, color="#1e293b")
    _draw_process(ax, 0.34, leg_y, 0.04, 0.036, "", fontsize=6)
    ax.text(0.39, leg_y + 0.018, "Процес", va="center", fontsize=8.5, color="#1e293b")
    _draw_datastore(ax, 0.48, leg_y, 0.045, 0.036, "", fontsize=6)
    ax.text(0.535, leg_y + 0.018, "Сховище даних", va="center", fontsize=8.5, color="#1e293b")
    ax.add_line(Line2D([0.67, 0.715], [leg_y + 0.018, leg_y + 0.018], color="#2563eb", linewidth=1.8, linestyle="--"))
    ax.text(0.725, leg_y + 0.018, "Межа довіри (TB1-TB3)", va="center", fontsize=8.5, color="#1e293b")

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
        "Дерево атак для найкритичніших загроз lab05_vulnapp (CVSS до 9.8 Critical)",
        ha="center",
        va="center",
        fontsize=13.5,
        fontweight="bold",
        color="#0f172a",
    )

    # Корінь
    _draw_tree_box(
        ax, 0.21, 0.81, 0.58, 0.105,
        "МЕТА: Отримати несанкціонований доступ до конфіденційних даних\n"
        "(doc_id=8 / /etc/passwd) або адміністративного контролю  [OR]",
        facecolor="#fee2e2", edgecolor="#991b1b", fontsize=9.3, fontweight="bold",
    )

    # Рівень 1 (3 гілки OR з чіткими проміжками)
    _draw_tree_box(
        ax, 0.025, 0.61, 0.31, 0.10,
        "Гілка OR-1: Обхід контролю доступу\nдо документів і файлів  [OR]",
        facecolor="#ffedd5", edgecolor="#c2410c", fontsize=8.6, fontweight="bold",
    )
    _draw_tree_box(
        ax, 0.365, 0.61, 0.28, 0.10,
        "Гілка OR-2: Пряме захоплення прав\nна /admin/* без перевірок  [OR]",
        facecolor="#fef3c7", edgecolor="#b45309", fontsize=8.6, fontweight="bold",
    )
    _draw_tree_box(
        ax, 0.675, 0.61, 0.30, 0.10,
        "Гілка OR-3: Локальна підробка\nадмін-cookie Flask  [AND]",
        facecolor="#ede9fe", edgecolor="#6d28d9", fontsize=8.6, fontweight="bold",
    )

    _draw_arrow(ax, 0.37, 0.81, 0.18, 0.715)
    _draw_arrow(ax, 0.50, 0.81, 0.505, 0.715)
    _draw_arrow(ax, 0.63, 0.81, 0.825, 0.715)

    # Рівень 2 під OR-1: IDOR (AND) окремо від Path Traversal (без входу!)
    _draw_tree_box(
        ax, 0.015, 0.415, 0.190, 0.095,
        "IDOR документа\n/document/8  [AND]",
        facecolor="#fff7ed", edgecolor="#ea580c", fontsize=8.2, fontweight="bold",
    )
    _draw_tree_box(
        ax, 0.222, 0.19, 0.120, 0.16,
        "Path Traversal (В9)\nбез входу:\n/download?name=\n../../etc/passwd\n(CWE-22 / CAPEC-126)",
        facecolor="#dcfce7", edgecolor="#15803d", fontsize=7.3,
    )
    _draw_arrow(ax, 0.145, 0.61, 0.110, 0.515)
    _draw_arrow(ax, 0.235, 0.61, 0.282, 0.355)

    # Листя IDOR (AND)
    _draw_tree_box(
        ax, 0.015, 0.19, 0.086, 0.15,
        "Увійти як\nuser\n(kovalenko,\nid=2)",
        facecolor="#dcfce7", edgecolor="#15803d", fontsize=7.5,
    )
    _draw_tree_box(
        ax, 0.115, 0.19, 0.090, 0.15,
        "Читати doc=8\nбез перевірки\nowner_id\n(В5, CWE-639)",
        facecolor="#dcfce7", edgecolor="#15803d", fontsize=7.4,
    )
    _draw_arrow(ax, 0.082, 0.415, 0.058, 0.345)
    _draw_arrow(ax, 0.138, 0.415, 0.160, 0.345)

    # Листя OR-2
    _draw_tree_box(
        ax, 0.365, 0.19, 0.132, 0.16,
        "В12 (CWE-862):\nPOST /admin/users/\n2/role без\n@admin_required\n(CAPEC-122)",
        facecolor="#dcfce7", edgecolor="#15803d", fontsize=7.5,
    )
    _draw_tree_box(
        ax, 0.513, 0.19, 0.132, 0.16,
        "В13 (CWE-78):\nGET /admin/ping?\nhost=127.0.0.1;id\n(shell=True, root)\n(CAPEC-88)",
        facecolor="#dcfce7", edgecolor="#15803d", fontsize=7.5,
    )
    _draw_arrow(ax, 0.47, 0.61, 0.431, 0.355)
    _draw_arrow(ax, 0.54, 0.61, 0.579, 0.355)

    # Листя OR-3 (AND)
    _draw_tree_box(
        ax, 0.675, 0.19, 0.142, 0.16,
        "В1 (CWE-798):\nВилучити статичний\nSECRET_KEY із\napp.py (рядок 34)\n(CAPEC-37)",
        facecolor="#dcfce7", edgecolor="#15803d", fontsize=7.5,
    )
    _draw_tree_box(
        ax, 0.833, 0.19, 0.142, 0.16,
        "CWE-565:\nПідписати cookie\nuid=1, role=admin\nчерез itsdangerous\n(CAPEC-31)",
        facecolor="#dcfce7", edgecolor="#15803d", fontsize=7.5,
    )
    _draw_arrow(ax, 0.79, 0.61, 0.746, 0.355)
    _draw_arrow(ax, 0.86, 0.61, 0.904, 0.355)

    # Контрзаходи
    _draw_tree_box(
        ax, 0.03, 0.04, 0.94, 0.09,
        "Контрзаходи lab05_vulnapp_after:  Reference Monitor (@login_required, @admin_required, _authorize_document) перекриває OR-1 та OR-2;\n"
        "secure_filename + is_relative_to + БД закриває В9;  ipaddress + shell=False закриває В13;  APP_SECRET_KEY / token_hex(32) перекриває OR-3.",
        facecolor="#e0f2fe", edgecolor="#0369a1", fontsize=8.4, fontweight="bold",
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
        "Gitleaks\n(секрети)",
        "Провалені\nтести pytest",
        "Експлуатовані\nPoC (із 6)",
    ]
    before_vals = list(_read_metrics("before"))
    after_vals = list(_read_metrics("after"))

    x = list(range(len(categories)))
    width = 0.35

    fig, ax = plt.subplots(figsize=(11.5, 5.6), dpi=180)
    bars1 = ax.bar([i - width / 2 for i in x], before_vals, width, label="До виправлення (lab05_vulnapp_before)", color="#ef4444")
    bars2 = ax.bar([i + width / 2 for i in x], after_vals, width, label="Після виправлення (lab05_vulnapp_after)", color="#22c55e")

    ax.set_ylabel("Кількість проблем / провалів", fontsize=10.5)
    ax.set_title("Порівняння результатів аудиту lab05_vulnapp (До vs Після)", fontsize=12.5, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(categories, fontsize=9.5)
    ymax = max(max(before_vals), max(after_vals), 10)
    ax.set_ylim(0, ymax + 3.5)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(loc="upper right", fontsize=9.5)

    for bar in bars1 + bars2:
        h = bar.get_height()
        ax.annotate(
            f"{int(h)}",
            xy=(bar.get_x() + bar.get_width() / 2, h),
            xytext=(0, 3),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=9.5,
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
