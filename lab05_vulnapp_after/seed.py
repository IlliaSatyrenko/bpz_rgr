"""Ініціалізація синтетичної БД та вкладень для виправленого стенда "Документообіг" (lab05_vulnapp_after)."""

import os
from pathlib import Path
import sqlite3
from werkzeug.security import generate_password_hash

DB_PATH = os.environ.get("DOCFLOW_DB", "/app/data/docflow.db")
UPLOAD_DIR = Path(os.environ.get("DOCFLOW_UPLOADS", "/app/uploads"))


def _hash_password(password: str) -> str:
    # БЕЗПЕЧНО (усунуто ВРАЗЛИВІСТЬ 4 / CWE-916): scrypt з унікальною сіллю
    return generate_password_hash(password, method="scrypt")


def seed_database(force_reset: bool = False) -> None:
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    if force_reset and os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            login TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            full_name TEXT NOT NULL,
            email TEXT NOT NULL,
            department TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            classification TEXT NOT NULL DEFAULT 'internal',
            owner_id INTEGER NOT NULL,
            attachment TEXT,
            FOREIGN KEY (owner_id) REFERENCES users (id)
        );

        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            doc_id INTEGER NOT NULL,
            author TEXT NOT NULL,
            body TEXT NOT NULL,
            FOREIGN KEY (doc_id) REFERENCES documents (id)
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            status TEXT NOT NULL,
            details TEXT
        );
        """
    )

    cur.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] == 0:
        users = [
            (1, "admin", _hash_password("admin-lab-2026"), "admin", "Адміністратор Стенда", "admin@docflow.local", "IT Security"),
            (2, "kovalenko", _hash_password("koval-2026"), "user", "І. Коваленко", "kovalenko@docflow.local", "Engineering"),
            (3, "melnyk", _hash_password("melnyk-2026"), "user", "О. Мельник", "melnyk@docflow.local", "HR"),
            (4, "shevchenko", _hash_password("shev-2026"), "auditor", "М. Шевченко", "shevchenko@docflow.local", "Compliance"),
        ]
        cur.executemany(
            "INSERT INTO users (id, login, password_hash, role, full_name, email, department) VALUES (?, ?, ?, ?, ?, ?, ?)",
            users,
        )

    cur.execute("SELECT COUNT(*) FROM documents")
    if cur.fetchone()[0] == 0:
        docs = [
            (1, "Політика інформаційної безпеки", "Загальний публічний документ навчального стенда \"Документообіг\".", "public", 1, "public_policy.txt"),
            (2, "Службова записка відділу розробки", "Синтетичні матеріали користувача kovalenko.", "internal", 2, "kovalenko_report.txt"),
            (3, "Звіт про тестування модуля пошуку", "Власні робочі нотатки користувача kovalenko.", "internal", 2, "kovalenko_report.txt"),
            (4, "Графік відпусток HR", "Синтетичний графік відділу HR (власник: melnyk).", "internal", 3, "melnyk_contract.txt"),
            (5, "Регламент внутрішнього аудиту", "Робочий документ аудитора shevchenko.", "internal", 4, "public_policy.txt"),
            (6, "План перевірки комплаєнсу", "Внутрішній план відділу Compliance (власник: shevchenko).", "internal", 4, "public_policy.txt"),
            (7, "Конфіденційний звіт адміністратора", "Синтетичний службовий документ адміністратора (owner_id=1).", "confidential", 1, "admin_audit_2026.txt"),
            (8, "Конфіденційний контракт та преміювання HR-2026", "CONFIDENTIAL-DOC-8-MELNYK: Синтетичний конфіденційний документ, що не належить kovalenko (owner_id=3).", "confidential", 3, "melnyk_contract.txt"),
        ]
        cur.executemany(
            "INSERT INTO documents (id, title, content, classification, owner_id, attachment) VALUES (?, ?, ?, ?, ?, ?)",
            docs,
        )

    files = {
        "public_policy.txt": "Docflow Public Security Policy (Synthetic Training File)\n",
        "kovalenko_report.txt": "Synthetic report owned by kovalenko.\n",
        "melnyk_contract.txt": "CONFIDENTIAL SYNTHETIC CONTRACT - Owner: melnyk\n",
        "admin_audit_2026.txt": "CONFIDENTIAL SYNTHETIC ADMIN AUDIT - Owner: admin\n",
    }
    for name, body in files.items():
        (UPLOAD_DIR / name).write_text(body, encoding="utf-8")

    conn.commit()
    conn.close()


if __name__ == "__main__":
    seed_database()
