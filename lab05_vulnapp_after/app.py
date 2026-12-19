"""Виправлений вебзастосунок "Документообіг" (lab05_vulnapp_after, Варіант 17).

Усунуто всі 6 профільних вразливостей (В1, В5, В8, В9, В12, В13) та супутні дефекти SAST/SCA
(В2 SQLi, В3 витік SQL, В4 MD5->scrypt, В6/В7 XSS, В10 SSRF, В11 pickle->json, CWE-384, root).
"""

import base64
from datetime import datetime, timezone
from functools import wraps
import hmac
import ipaddress
import json
import os
import random
import secrets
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
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename

from seed import DB_PATH, UPLOAD_DIR, seed_database

app = Flask(__name__)

# БЕЗПЕЧНО (усунуто ВРАЗЛИВІСТЬ 1 / CWE-798, CWE-565): секрет із середовища або криптографічно стійкий ефемерний ключ
app.config["SECRET_KEY"] = os.environ.get("APP_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

AVATAR_COLORS = ("#2563eb", "#0f766e", "#7c3aed", "#b45309")
ALLOWED_PROFILE_FIELDS = frozenset({"full_name", "email", "department"})
ALLOWED_ROLES = frozenset({"user", "auditor", "admin"})
ALLOWED_FETCH_URLS = {
    "https://example.com": "https://example.com/",
    "https://example.com/": "https://example.com/",
}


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


def _pick_badge_color() -> str:
    # Некриптографічний вибір кольору UI-бейджа (FP у тріажі Bandit B311)
    return random.choice(AVATAR_COLORS)  # nosec B311


def _get_or_create_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def _verify_csrf() -> bool:
    expected = session.get("csrf_token") or ""
    provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token") or ""
    if not expected or not provided:
        return False
    return hmac.compare_digest(expected, provided)


def _is_json_preferred() -> bool:
    return (
        request.path.startswith("/api/")
        or request.path == "/download"
        or request.is_json
        or request.args.get("format") == "json"
        or "application/json" in request.headers.get("Accept", "")
    )


@app.before_request
def load_authenticated_user() -> None:
    g.user = None
    uid = session.get("uid")
    if uid is None:
        return
    db = get_db()
    user = db.execute(
        "SELECT id, login, role, full_name, email, department FROM users WHERE id = ?",
        (uid,),
    ).fetchone()
    if user is None:
        session.clear()
        return
    g.user = user


def login_required(view):
    """Reference Monitor: обов'язкова перевірка автентифікації."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            write_audit("anonymous", "access", request.path, "denied", "unauthenticated")
            if _is_json_preferred():
                return jsonify({"error": "Unauthorized"}), 401
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    """Reference Monitor: обов'язкова перевірка ролі admin на рівні функцій."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            write_audit("anonymous", "admin_access", request.path, "denied", "unauthenticated")
            return jsonify({"error": "Unauthorized"}), 401
        if g.user["role"] != "admin":
            write_audit(g.user["login"], "admin_access", request.path, "denied", "requires admin role")
            return jsonify({"error": "Forbidden"}), 403
        return view(*args, **kwargs)

    return wrapped


def _authorize_document(doc_id: int):
    db = get_db()
    doc = db.execute(
        "SELECT id, title, content, classification, owner_id, attachment FROM documents WHERE id = ?",
        (doc_id,),
    ).fetchone()
    if doc is None:
        return None, 404
    if g.user["role"] == "admin" or doc["owner_id"] == g.user["id"] or doc["classification"] == "public":
        return doc, 200
    write_audit(
        g.user["login"],
        "doc_read",
        f"document:{doc_id}",
        "denied",
        f"owner_id={doc['owner_id']} actor_id={g.user['id']}",
    )
    return None, 403


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "app": "lab05_vulnapp", "state": "after"}), 200


@app.route("/", methods=["GET"])
def index():
    db = get_db()
    if g.user:
        if g.user["role"] == "admin":
            docs = db.execute(
                "SELECT d.id, d.title, d.classification, d.owner_id, u.login AS owner_login "
                "FROM documents d JOIN users u ON u.id = d.owner_id ORDER BY d.id"
            ).fetchall()
        else:
            docs = db.execute(
                "SELECT d.id, d.title, d.classification, d.owner_id, u.login AS owner_login "
                "FROM documents d JOIN users u ON u.id = d.owner_id "
                "WHERE d.owner_id = ? OR d.classification = 'public' ORDER BY d.id",
                (g.user["id"],),
            ).fetchall()
    else:
        docs = db.execute(
            "SELECT d.id, d.title, d.classification, d.owner_id, u.login AS owner_login "
            "FROM documents d JOIN users u ON u.id = d.owner_id "
            "WHERE d.classification = 'public' ORDER BY d.id"
        ).fetchall()
    return render_template("index.html", user=g.user, documents=docs)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    data = request.get_json(silent=True) or request.form
    raw_login = data.get("login")
    raw_password = data.get("password")
    user_login = raw_login.strip() if isinstance(raw_login, str) else ""
    password = raw_password if isinstance(raw_password, str) else ""

    # БЕЗПЕЧНО (усунуто ВРАЗЛИВІСТЬ 2 / CWE-89 та ВРАЗЛИВІСТЬ 3 / CWE-209): параметризований SQL + без витоку помилок
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE login = ?", (user_login,)).fetchone()
    if user is None or not check_password_hash(user["password_hash"], password):
        write_audit(user_login or "anonymous", "login", "auth", "denied", "invalid credentials")
        if request.is_json:
            return jsonify({"error": "Invalid credentials"}), 401
        return render_template("login.html", error="Невірний логін або пароль"), 401

    # БЕЗПЕЧНО (усунуто CWE-384): очистка сесії та генерація нового CSRF-токена
    session.clear()
    session["uid"] = user["id"]
    session["login"] = user["login"]
    session["role"] = user["role"]
    session["badge"] = _pick_badge_color()
    csrf_token = _get_or_create_csrf_token()
    write_audit(user["login"], "login", "auth", "allowed", "session started")

    if request.is_json:
        return jsonify(
            {"status": "ok", "uid": user["id"], "login": user["login"], "role": user["role"], "csrf_token": csrf_token}
        ), 200
    return redirect(url_for("index"))


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/api/csrf-token", methods=["GET"])
@login_required
def api_csrf_token():
    return jsonify({"csrf_token": _get_or_create_csrf_token()}), 200


@app.route("/api/me", methods=["GET"])
@login_required
def api_me():
    return jsonify({"uid": g.user["id"], "login": g.user["login"], "role": g.user["role"]}), 200


@app.route("/document/<int:doc_id>", methods=["GET"])
@login_required
def view_document(doc_id: int):
    # БЕЗПЕЧНО (усунуто ВРАЗЛИВІСТЬ 5 / CWE-639): перевірка власника або ролі admin
    doc, code = _authorize_document(doc_id)
    if code == 404:
        return "Document not found", 404
    if code == 403:
        return "Forbidden", 403
    db = get_db()
    comments = db.execute("SELECT id, doc_id, author, body FROM comments WHERE doc_id = ? ORDER BY id", (doc_id,)).fetchall()
    return render_template("document.html", doc=doc, comments=comments, csrf_token=_get_or_create_csrf_token())


@app.route("/api/document/<int:doc_id>", methods=["GET"])
@login_required
def api_document(doc_id: int):
    # БЕЗПЕЧНО (усунуто ВРАЗЛИВІСТЬ 5 / CWE-639): перевірка власника або ролі admin
    doc, code = _authorize_document(doc_id)
    if code == 404:
        return jsonify({"error": "Document not found"}), 404
    if code == 403:
        return jsonify({"error": "Forbidden"}), 403
    return jsonify(dict(doc)), 200


@app.route("/comment/<int:doc_id>", methods=["POST"])
@login_required
def add_comment(doc_id: int):
    if not _verify_csrf():
        return "Forbidden: invalid CSRF token", 403
    _, code = _authorize_document(doc_id)
    if code != 200:
        return "Forbidden" if code == 403 else "Not found", code
    body = request.form.get("body", "")
    db = get_db()
    db.execute(
        "INSERT INTO comments (doc_id, author, body) VALUES (?, ?, ?)",
        (doc_id, g.user["login"], body),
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
    return render_template("search.html", q=q, documents=docs)


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    db = get_db()
    if request.method == "POST":
        # БЕЗПЕЧНО (усунуто ВРАЗЛИВІСТЬ 8 / CWE-352): синхронізований CSRF-токен + білий список полів
        if not _verify_csrf():
            write_audit(g.user["login"], "profile_update", "profile", "denied", "missing/invalid CSRF")
            if request.is_json:
                return jsonify({"error": "Invalid or missing CSRF token"}), 403
            return "Forbidden: invalid CSRF token", 403

        data = request.get_json(silent=True) or request.form
        forbidden = set(data.keys()) - ALLOWED_PROFILE_FIELDS - {"csrf_token"}
        if forbidden:
            write_audit(g.user["login"], "profile_tampering", "profile", "denied", str(sorted(forbidden)))
            return jsonify({"error": f"Forbidden fields: {sorted(forbidden)}"}), 400

        full_name = data.get("full_name", g.user["full_name"])
        email = data.get("email", g.user["email"])
        department = data.get("department", g.user["department"])
        db.execute(
            "UPDATE users SET full_name = ?, email = ?, department = ? WHERE id = ?",
            (full_name, email, department, g.user["id"]),
        )
        db.commit()

        if request.is_json:
            updated = db.execute(
                "SELECT id, login, role, full_name, email, department FROM users WHERE id = ?",
                (g.user["id"],),
            ).fetchone()
            return jsonify({"status": "updated", "user": dict(updated)}), 200

    user = db.execute(
        "SELECT id, login, role, full_name, email, department FROM users WHERE id = ?",
        (g.user["id"],),
    ).fetchone()
    return render_template("profile.html", user=user, csrf_token=_get_or_create_csrf_token())


@app.route("/download", methods=["GET"])
@login_required
def download():
    # БЕЗПЕЧНО (усунуто ВРАЗЛИВІСТЬ 9 / CWE-22): нормалізація шляху + перевірка прав на файл
    raw_name = request.args.get("name", "")
    if not raw_name or "/" in raw_name or "\\" in raw_name or ".." in raw_name:
        write_audit(g.user["login"], "file_download", raw_name or "empty", "denied", "path traversal attempt")
        return jsonify({"error": "Invalid file name"}), 400

    safe_name = secure_filename(raw_name)
    if not safe_name or safe_name != raw_name:
        return jsonify({"error": "Invalid file name"}), 400

    base_dir = UPLOAD_DIR.resolve()
    target = (base_dir / safe_name).resolve()
    if not target.is_relative_to(base_dir) or not target.is_file():
        return jsonify({"error": "File not found"}), 404

    if g.user["role"] != "admin":
        db = get_db()
        allowed = db.execute(
            "SELECT id FROM documents WHERE attachment = ? AND (owner_id = ? OR classification = 'public') LIMIT 1",
            (safe_name, g.user["id"]),
        ).fetchone()
        if allowed is None:
            write_audit(g.user["login"], "file_download", safe_name, "denied", "unauthorized attachment")
            return jsonify({"error": "Forbidden"}), 403

    return send_file(target, as_attachment=True)


@app.route("/fetch", methods=["GET"])
@login_required
def fetch_url():
    # БЕЗПЕЧНО (усунуто ВРАЗЛИВІСТЬ 10 / CWE-918): суворий білий список фіксованих HTTPS URL
    raw_url = request.args.get("url", "").strip()
    target_url = ALLOWED_FETCH_URLS.get(raw_url)
    if target_url is None:
        write_audit(g.user["login"], "ssrf_attempt", raw_url, "denied", "url not in allowlist")
        return jsonify({"error": "URL host or scheme is not allowed"}), 403
    try:
        resp = requests.get(target_url, timeout=3, allow_redirects=False)
        return resp.text, resp.status_code
    except requests.RequestException:
        return jsonify({"error": "Upstream request failed"}), 502


@app.route("/prefs", methods=["GET", "POST"])
def prefs():
    # БЕЗПЕЧНО (усунуто ВРАЗЛИВІСТЬ 11 / CWE-502): JSON замість pickle
    raw = request.cookies.get("prefs")
    if raw:
        try:
            data = json.loads(base64.b64decode(raw).decode("utf-8"))
            if isinstance(data, dict):
                return jsonify({"prefs": data}), 200
        except (ValueError, UnicodeDecodeError):
            return jsonify({"error": "Invalid prefs cookie"}), 400
    default = {"theme": "light", "lang": "uk"}
    token = base64.b64encode(json.dumps(default).encode("utf-8")).decode("ascii")
    resp = make_response(jsonify({"prefs": default}))
    resp.set_cookie("prefs", token, httponly=True, samesite="Lax")
    return resp


@app.route("/admin/users", methods=["GET"])
@admin_required
def admin_users():
    # БЕЗПЕЧНО (усунуто ВРАЗЛИВІСТЬ 12 / CWE-862): @admin_required і без password_hash
    db = get_db()
    users = db.execute("SELECT id, login, role, full_name, email, department FROM users ORDER BY id").fetchall()
    if request.args.get("format") == "json" or "application/json" in request.headers.get("Accept", ""):
        return jsonify([dict(u) for u in users]), 200
    return render_template("admin.html", users=users)


@app.route("/admin/users/<int:uid>/role", methods=["POST"])
@admin_required
def admin_set_role(uid: int):
    # БЕЗПЕЧНО (усунуто ВРАЗЛИВІСТЬ 12 / CWE-862): @admin_required + CSRF + whitelist ролі
    if not _verify_csrf():
        return jsonify({"error": "Invalid or missing CSRF token"}), 403
    data = request.get_json(silent=True) or request.form
    new_role = data.get("role", "")
    if new_role not in ALLOWED_ROLES:
        return jsonify({"error": "Invalid role"}), 400
    if uid == g.user["id"] and new_role != "admin":
        return jsonify({"error": "Cannot demote current admin"}), 400
    db = get_db()
    cur = db.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, uid))
    if cur.rowcount == 0:
        return jsonify({"error": "User not found"}), 404
    db.commit()
    write_audit(g.user["login"], "admin_set_role", f"user:{uid}", "allowed", f"role={new_role}")
    return jsonify({"status": "role_updated", "uid": uid, "role": new_role}), 200


@app.route("/admin/ping", methods=["GET", "POST"])
@admin_required
def admin_ping():
    # БЕЗПЕЧНО (усунуто ВРАЗЛИВІСТЬ 13 / CWE-862, CWE-78): @admin_required + ipaddress + shell=False
    host = request.values.get("host", "127.0.0.1")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        write_audit(g.user["login"], "admin_ping", host, "denied", "invalid IP address")
        return jsonify({"error": "Invalid IP address"}), 400

    out = subprocess.run(
        ["/bin/ping", "-c", "1", host],
        shell=False,
        capture_output=True,
        text=True,
        timeout=5,
    )
    return jsonify({"stdout": out.stdout, "stderr": out.stderr, "returncode": out.returncode}), 200


if __name__ == "__main__":
    seed_database()
    app.run(host="127.0.0.1", port=5000, debug=False)
