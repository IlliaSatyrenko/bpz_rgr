"""Навчальний вразливий вебзастосунок "Документообіг" (lab05_vulnapp_before).

Відтворює структуру та 13 пронумерованих вразливостей навчального стенда курсу БПЗ
(табл. 6.1, с. 70-72, 89) для аудиту варіанта 17 ("контроль доступу та IDOR").
"""

import base64
from datetime import datetime, timezone
import hashlib
import os
import pickle
import random
import sqlite3
import subprocess
import requests
from flask import (
    Flask,
    g,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)

from seed import DB_PATH, UPLOAD_DIR, seed_database

app = Flask(__name__)

# ВРАЗЛИВІСТЬ 1 (CWE-798): жорстко закодований секретний ключ сесії
app.secret_key = "bpz-docflow-dev-secret-2026"  # ТЕСТОВИЙ КЛЮЧ - не використовувати поза стендом

AVATAR_COLORS = ("#2563eb", "#0f766e", "#7c3aed", "#b45309")


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(exc=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def write_audit(actor: str, action: str, target: str, status: str, details: str = "") -> None:
    db = get_db()
    db.execute(
        "INSERT INTO audit_log (ts, actor, action, target, status, details) VALUES (?, ?, ?, ?, ?, ?)",
        (datetime.now(timezone.utc).isoformat(), actor, action, target, status, details),
    )
    db.commit()


def _weak_hash(password: str) -> str:
    # ВРАЗЛИВІСТЬ 4 (CWE-916): слабке хешування пароля MD5 без солі
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def _pick_badge_color() -> str:
    # Потенційний FP для Bandit B311: некриптографічний вибір кольору UI-бейджа
    return random.choice(AVATAR_COLORS)


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "app": "lab05_vulnapp", "state": "before"}), 200


@app.route("/", methods=["GET"])
def index():
    db = get_db()
    user = None
    if session.get("uid"):
        user = db.execute("SELECT * FROM users WHERE id = ?", (session["uid"],)).fetchone()
        docs = db.execute(
            """
            SELECT d.id, d.title, d.classification, d.owner_id, u.login AS owner_login
            FROM documents d
            JOIN users u ON u.id = d.owner_id
            WHERE d.owner_id = ? OR d.classification = 'public'
            ORDER BY d.id
            """,
            (session["uid"],),
        ).fetchall()
    else:
        docs = db.execute(
            """
            SELECT d.id, d.title, d.classification, d.owner_id, u.login AS owner_login
            FROM documents d
            JOIN users u ON u.id = d.owner_id
            WHERE d.classification = 'public'
            ORDER BY d.id
            """
        ).fetchall()
    return render_template("index.html", user=user, documents=docs)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    data = request.get_json(silent=True) or request.form
    user_login = data.get("login", "")
    password = data.get("password", "")
    pw_hash = _weak_hash(password)

    # ВРАЗЛИВІСТЬ 2 (CWE-89): SQL-ін'єкція через пряму конкатенацію рядка
    query = f"SELECT * FROM users WHERE login = '{user_login}' AND password_hash = '{pw_hash}'"
    db = get_db()
    try:
        user = db.execute(query).fetchone()
    except sqlite3.Error as exc:
        # ВРАЗЛИВІСТЬ 3 (CWE-209): розкриття тексту SQL-запиту та помилки БД у відповіді
        return f"Помилка БД: {exc}. Запит: {query}", 500

    if user is None:
        write_audit(user_login or "anonymous", "login", "auth", "denied", "invalid credentials")
        return render_template("login.html", error="Невірний логін або пароль"), 401

    # Додаткова вада (CWE-384): фіксація сесії - відсутній session.clear() перед логіном
    session["uid"] = user["id"]
    session["login"] = user["login"]
    session["role"] = user["role"]
    session["badge"] = _pick_badge_color()
    write_audit(user["login"], "login", "auth", "allowed", "session started")

    if request.is_json:
        return jsonify({"status": "ok", "uid": user["id"], "login": user["login"], "role": user["role"]}), 200
    return redirect(url_for("index"))


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/api/me", methods=["GET"])
def api_me():
    if not session.get("uid"):
        return jsonify({"error": "Unauthorized"}), 401
    return jsonify({"uid": session.get("uid"), "login": session.get("login"), "role": session.get("role")}), 200


@app.route("/document/<int:doc_id>", methods=["GET"])
def view_document(doc_id: int):
    if not session.get("uid"):
        return redirect(url_for("login"))
    db = get_db()
    # ВРАЗЛИВІСТЬ 5 (CWE-639): IDOR у перегляді документів - немає перевірки owner_id == session["uid"]
    doc = db.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
    if doc is None:
        return "Document not found", 404
    comments = db.execute("SELECT * FROM comments WHERE doc_id = ? ORDER BY id", (doc_id,)).fetchall()
    return render_template("document.html", doc=doc, comments=comments)


@app.route("/api/document/<int:doc_id>", methods=["GET"])
def api_document(doc_id: int):
    if not session.get("uid"):
        return jsonify({"error": "Unauthorized"}), 401
    db = get_db()
    # ВРАЗЛИВІСТЬ 5 (CWE-639): IDOR у API перегляду документів
    doc = db.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
    if doc is None:
        return jsonify({"error": "Document not found"}), 404
    return jsonify(dict(doc)), 200


@app.route("/comment/<int:doc_id>", methods=["POST"])
def add_comment(doc_id: int):
    if not session.get("uid"):
        return redirect(url_for("login"))
    # ВРАЗЛИВІСТЬ 7 (CWE-79): збережений XSS (вивід у document.html з |safe без санітизації)
    body = request.form.get("body", "")
    db = get_db()
    db.execute(
        "INSERT INTO comments (doc_id, author, body) VALUES (?, ?, ?)",
        (doc_id, session.get("login", "user"), body),
    )
    db.commit()
    return redirect(url_for("view_document", doc_id=doc_id))


@app.route("/search", methods=["GET"])
def search():
    q = request.args.get("q", "")
    docs = []
    if q:
        db = get_db()
        docs = db.execute(
            "SELECT id, title, classification FROM documents WHERE title LIKE ? AND classification = 'public'",
            (f"%{q}%",),
        ).fetchall()
    # ВРАЗЛИВІСТЬ 6 (CWE-79): відображений XSS у search.html через {{ q|safe }}
    return render_template("search.html", q=q, documents=docs)


@app.route("/profile", methods=["GET", "POST"])
def profile():
    if not session.get("uid"):
        return redirect(url_for("login"))
    db = get_db()
    if request.method == "POST":
        # ВРАЗЛИВІСТЬ 8 (CWE-352): CSRF у зміні профілю та відсутність білого списку полів (допускається role)
        data = request.get_json(silent=True) or request.form
        if "full_name" in data:
            db.execute("UPDATE users SET full_name = ? WHERE id = ?", (data["full_name"], session["uid"]))
        if "email" in data:
            db.execute("UPDATE users SET email = ? WHERE id = ?", (data["email"], session["uid"]))
        if "department" in data:
            db.execute("UPDATE users SET department = ? WHERE id = ?", (data["department"], session["uid"]))
        if "role" in data:
            db.execute("UPDATE users SET role = ? WHERE id = ?", (data["role"], session["uid"]))
            session["role"] = data["role"]
        db.commit()
        if request.is_json:
            user = db.execute("SELECT id, login, role, full_name, email, department FROM users WHERE id = ?", (session["uid"],)).fetchone()
            return jsonify({"status": "updated", "user": dict(user)}), 200
    user = db.execute("SELECT id, login, role, full_name, email, department FROM users WHERE id = ?", (session["uid"],)).fetchone()
    return render_template("profile.html", user=user)


@app.route("/download", methods=["GET"])
def download():
    # ВРАЗЛИВІСТЬ 9 (CWE-22): обхід каталогів (Path Traversal) та відсутність перевірки доступу
    name = request.args.get("name", "")
    if not name:
        return jsonify({"error": "Missing name parameter"}), 400
    path = os.path.join(str(UPLOAD_DIR), name)
    if not os.path.isfile(path):
        return jsonify({"error": "File not found"}), 404
    return send_file(path, as_attachment=True)


@app.route("/fetch", methods=["GET"])
def fetch_url():
    # ВРАЗЛИВІСТЬ 10 (CWE-918): SSRF у завантаженні за URL (доступ до http://internal:5001/secret)
    url = request.args.get("url", "")
    if not url:
        return jsonify({"error": "Missing url parameter"}), 400
    try:
        resp = requests.get(url, timeout=3)
        return resp.text, resp.status_code
    except requests.RequestException as exc:
        return jsonify({"error": str(exc)}), 502


@app.route("/prefs", methods=["GET", "POST"])
def prefs():
    # ВРАЗЛИВІСТЬ 11 (CWE-502): небезпечна десеріалізація pickle із cookie
    raw = request.cookies.get("prefs")
    if raw:
        data = pickle.loads(base64.b64decode(raw))
        return jsonify({"prefs": data}), 200
    default = {"theme": "light", "lang": "uk"}
    token = base64.b64encode(pickle.dumps(default)).decode("ascii")
    resp = make_response(jsonify({"prefs": default}))
    resp.set_cookie("prefs", token)
    return resp


@app.route("/admin/users", methods=["GET"])
def admin_users():
    # ВРАЗЛИВІСТЬ 12 (CWE-862): відсутність перевірки прав адміністратора
    db = get_db()
    users = db.execute("SELECT id, login, password_hash, role, full_name, email, department FROM users ORDER BY id").fetchall()
    if request.args.get("format") == "json" or "application/json" in request.headers.get("Accept", ""):
        return jsonify([dict(u) for u in users]), 200
    return render_template("admin.html", users=users)


@app.route("/admin/users/<int:uid>/role", methods=["POST"])
def admin_set_role(uid: int):
    # ВРАЗЛИВІСТЬ 12 (CWE-862): зміна ролі користувача без перевірки автентифікації та ролі admin
    data = request.get_json(silent=True) or request.form
    new_role = data.get("role", "user")
    db = get_db()
    db.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, uid))
    db.commit()
    return jsonify({"status": "role_updated", "uid": uid, "role": new_role}), 200


@app.route("/admin/ping", methods=["GET", "POST"])
def admin_ping():
    # ВРАЗЛИВІСТЬ 13 (CWE-78) + відсутність перевірки прав (CWE-862): ін'єкція команди ОС через shell=True
    host = request.values.get("host", "127.0.0.1")
    out = subprocess.run(
        f"ping -c 1 {host}",
        shell=True,
        capture_output=True,
        text=True,
        timeout=5,
    )
    return jsonify({"stdout": out.stdout, "stderr": out.stderr, "returncode": out.returncode}), 200


if __name__ == "__main__":
    seed_database()
    # Потенційний FP для Bandit B104: прив'язка всередині ізольованого Docker-контейнера (хост - 127.0.0.1:8080)
    app.run(host="0.0.0.0", port=5000, debug=False)
