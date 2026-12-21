"""Hardened version of we45/Vulnerable-Flask-App (Variant 17: Access Control & IDOR).

Preserves all legitimate functional routes while fixing:
- CWE-347: disabled JWT signature verification in /get/<cust_id>
- CWE-639: horizontal/vertical IDOR in /get/<cust_id>, /fetch/customer, /search
- CWE-798: hardcoded JWT/Flask secret keys and plaintext default passwords
- CWE-306: unauthenticated access to /yaml, /yaml_hammer, /xxe, /xxe_uploader
- CWE-502: unsafe yaml.load() deserialization in /yaml_hammer
- CWE-611: unvalidated XML parsing in .docx uploads (/xxe_uploader)
- CWE-89:  raw SQL string formatting in /search
- CWE-1336: Server-Side Template Injection in 404 and /search error handlers
- CWE-916: unsalted MD5 password hashing in /register/user
- CWE-200: leaking full URL map on / and full credit card numbers in API responses
- CWE-250: running app container as root (fixed in Dockerfile via USER appuser)
"""

from __future__ import annotations

import datetime
from functools import wraps
import os
from pathlib import Path
import secrets
import zipfile

from defusedxml import ElementTree as DefusedET
from defusedxml.common import DefusedXmlException
from docx import Document
from flask import Flask, g, jsonify, render_template, request
from flask_sqlalchemy import SQLAlchemy
import jwt
from jwt.exceptions import InvalidTokenError
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
import yaml

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
UPLOAD_DIR = BASE_DIR / "Files"
DATA_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

APP_PORT = int(os.environ.get("APP_PORT", "5050"))
JWT_ISSUER = "we45"
JWT_TTL_MINUTES = 60
ALLOWED_YAML_EXT = frozenset({".yml", ".yaml"})
ALLOWED_DOCX_EXT = frozenset({".docx"})

app = Flask(__name__, template_folder="templates")
app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{(DATA_DIR / 'app.db').as_posix()}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["JWT_SECRET_KEY"] = os.environ.get("JWT_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024  # 1 MiB upload limit

db = SQLAlchemy(app)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="user")


class Customer(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    first_name = db.Column(db.String(80), nullable=False)
    last_name = db.Column(db.String(80), nullable=False)
    email = db.Column(db.String(120), nullable=False)
    ccn = db.Column(db.String(32), nullable=True)
    username = db.Column(db.String(80), nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    owner_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)


class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ts = db.Column(db.String(40), nullable=False)
    actor = db.Column(db.String(80), nullable=False)
    action = db.Column(db.String(80), nullable=False)
    target = db.Column(db.String(120), nullable=False)
    decision = db.Column(db.String(20), nullable=False)
    detail = db.Column(db.String(255), nullable=False, default="")


def _write_audit(actor: str, action: str, target: str, decision: str, detail: str = "") -> None:
    try:
        entry = AuditLog(
            ts=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            actor=(actor or "anonymous")[:80],
            action=action[:80],
            target=str(target)[:120],
            decision=decision[:20],
            detail=detail[:255],
        )
        db.session.add(entry)
        db.session.commit()
    except Exception:
        db.session.rollback()


def _mask_ccn(ccn: str | None) -> str:
    if not ccn:
        return ""
    digits = "".join(ch for ch in ccn if ch.isdigit())
    if len(digits) < 4:
        return "****"
    return f"****-****-****-{digits[-4:]}"


def _serialize_customer(record: Customer) -> dict:
    return {
        "id": record.id,
        "firstname": record.first_name,
        "lastname": record.last_name,
        "email": record.email,
        "cc_num": _mask_ccn(record.ccn),
        "username": record.username,
        "owner_id": record.owner_id,
    }


def _extract_bearer_token() -> str | None:
    raw = request.headers.get("Authorization", "").strip()
    if not raw:
        return None
    if raw.lower().startswith("bearer "):
        return raw[7:].strip() or None
    return raw


def _issue_jwt(user: User) -> str:
    now = datetime.datetime.now(datetime.timezone.utc)
    payload = {
        "sub": str(user.id),
        "user": user.username,
        "iss": JWT_ISSUER,
        "iat": now,
        "nbf": now,
        "exp": now + datetime.timedelta(minutes=JWT_TTL_MINUTES),
    }
    return jwt.encode(payload, app.config["JWT_SECRET_KEY"], algorithm="HS256")


def verify_jwt(token: str) -> dict | None:
    try:
        return jwt.decode(
            token,
            app.config["JWT_SECRET_KEY"],
            algorithms=["HS256"],
            issuer=JWT_ISSUER,
            leeway=10,
            options={"require": ["exp", "nbf", "iat", "iss", "sub"]},
        )
    except InvalidTokenError:
        return None


def jwt_required(view):
    """Reference Monitor: verify signed JWT and load authoritative User row from DB."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        token = _extract_bearer_token()
        if not token:
            _write_audit("anonymous", request.path, request.method, "denied", "missing JWT")
            return jsonify({"Error": "Not Authenticated!"}), 401
        claims = verify_jwt(token)
        if not claims:
            _write_audit("anonymous", request.path, request.method, "denied", "invalid JWT")
            return jsonify({"Error": "Invalid Token"}), 401
        try:
            uid = int(claims["sub"])
        except (TypeError, ValueError):
            return jsonify({"Error": "Invalid Token"}), 401
        user = db.session.get(User, uid)
        if not user:
            return jsonify({"Error": "Invalid Token"}), 401
        g.user = user
        g.jwt_claims = claims
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    """Function-level authorization: requires authenticated user with role == 'admin'."""

    @wraps(view)
    @jwt_required
    def wrapped(*args, **kwargs):
        if g.user.role != "admin":
            _write_audit(g.user.username, request.path, request.method, "denied", "admin role required")
            return jsonify({"Error": "Forbidden"}), 403
        return view(*args, **kwargs)

    return wrapped


def _authorize_customer(customer_id: int) -> tuple[Customer | None, int]:
    """Object-level authorization (prevents horizontal & vertical IDOR / BOLA)."""
    record = db.session.get(Customer, customer_id)
    if record is None:
        return None, 404
    if g.user.role == "admin" or record.owner_id == g.user.id:
        return record, 200
    _write_audit(
        g.user.username,
        request.path,
        f"customer:{customer_id}",
        "denied",
        f"owner_id={record.owner_id}",
    )
    return None, 403


def _safe_save_upload(file_storage, allowed_exts: frozenset[str]) -> tuple[Path | None, str | None]:
    raw_name = (file_storage.filename or "").strip()
    safe_name = secure_filename(raw_name)
    if not safe_name:
        return None, "Invalid file name"
    ext = Path(safe_name).suffix.lower()
    if ext not in allowed_exts:
        return None, f"Unsupported file type: {ext or 'none'}"
    unique_name = f"{secrets.token_hex(8)}_{safe_name}"
    base_dir = UPLOAD_DIR.resolve()
    target = (base_dir / unique_name).resolve()
    if not target.is_relative_to(base_dir):
        return None, "Invalid upload path"
    file_storage.save(str(target))
    return target, None


def _validate_docx_xml_safe(docx_path: Path) -> bool:
    """Parse every XML member inside a .docx zip with defusedxml to block XXE/DTD bombs."""
    if not zipfile.is_zipfile(str(docx_path)):
        return False
    try:
        with zipfile.ZipFile(str(docx_path), "r") as zf:
            members = zf.infolist()
            if len(members) > 200:
                return False
            total_uncompressed = sum(info.file_size for info in members)
            if total_uncompressed > 5 * 1024 * 1024:
                return False
            for info in members:
                if info.filename.lower().endswith((".xml", ".rels")):
                    raw_xml = zf.read(info.filename)
                    DefusedET.fromstring(raw_xml)
        return True
    except (DefusedXmlException, zipfile.BadZipFile, OSError, ValueError):
        return False


def _seed_database() -> None:
    db.create_all()
    if User.query.first():
        return

    admin_name = os.environ.get("APP_ADMIN_USER") or "admin"
    admin_pass = os.environ.get("APP_ADMIN_PASSWORD") or secrets.token_urlsafe(24)
    demo_name = os.environ.get("APP_DEMO_USER") or "alice"
    demo_pass = os.environ.get("APP_DEMO_PASSWORD") or secrets.token_urlsafe(24)
    other_name = os.environ.get("APP_OTHER_USER") or "bob"
    other_pass = os.environ.get("APP_OTHER_PASSWORD") or secrets.token_urlsafe(24)

    admin_user = User(
        username=admin_name,
        password_hash=generate_password_hash(admin_pass, method="scrypt"),
        role="admin",
    )
    alice_user = User(
        username=demo_name,
        password_hash=generate_password_hash(demo_pass, method="scrypt"),
        role="user",
    )
    bob_user = User(
        username=other_name,
        password_hash=generate_password_hash(other_pass, method="scrypt"),
        role="user",
    )
    db.session.add_all([admin_user, alice_user, bob_user])
    db.session.commit()

    # Synthetic seed customers matching upstream schema with explicit owner_id
    seed_customers = [
        ("Alice", "Carter", "alice.carter@example.test", "4111111111111111", "alice_c", alice_user.id),
        ("Bob", "Miller", "bob.miller@example.test", "5500000000000004", "bob_m", bob_user.id),
        ("Claire", "Gray", "claire.gray@example.test", "340000000000009", "claire_g", bob_user.id),
        ("David", "Leon", "david.leon@example.test", "6011000000000004", "dleon", bob_user.id),
        ("Eva", "Stone", "eva.stone@example.test", "4222222222222", "eva_s", admin_user.id),
    ]
    for fn, ln, email, ccn, uname, owner_id in seed_customers:
        db.session.add(
            Customer(
                first_name=fn,
                last_name=ln,
                email=email,
                ccn=ccn,
                username=uname,
                password_hash=generate_password_hash(secrets.token_urlsafe(18), method="scrypt"),
                owner_id=owner_id,
            )
        )
    db.session.commit()


@app.errorhandler(404)
def pnf(_err):
    return render_template("error.html", code=404, message="Resource not found"), 404


@app.errorhandler(413)
def too_large(_err):
    return jsonify({"Error": "Uploaded file exceeds size limit"}), 413


@app.errorhandler(500)
def internal_error(_err):
    db.session.rollback()
    return render_template("error.html", code=500, message="Internal server error"), 500


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"}), 200


@app.route("/", methods=["GET"])
def sitemap():
    # Do not expose full internal url_map to unauthenticated visitors (CWE-200).
    return render_template("index.html"), 200


@app.route("/register/user", methods=["POST"])
def register_user():
    content = request.get_json(silent=True)
    if not isinstance(content, dict):
        return jsonify({"Error": "Invalid Request"}), 400
    username = content.get("username")
    password = content.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify({"Error": "username and password must be strings"}), 400
    username = username.strip()
    if len(username) < 3 or len(password) < 8:
        return jsonify({"Error": "Invalid username or weak password"}), 400
    # Prevent mass-assignment privilege escalation (ignore/reject client-supplied role).
    if "role" in content and content["role"] != "user":
        return jsonify({"Error": "Cannot self-assign privileged role"}), 403
    if User.query.filter_by(username=username).first():
        return jsonify({"Error": "Username already exists"}), 409

    new_user = User(
        username=username,
        password_hash=generate_password_hash(password, method="scrypt"),
        role="user",
    )
    db.session.add(new_user)
    db.session.commit()
    _write_audit(username, "/register/user", username, "allowed", "role=user")
    return jsonify({"Created": f"User: {username} has been created", "role": "user"}), 201


@app.route("/register/customer", methods=["POST"])
@jwt_required
def register_customer():
    content = request.get_json(silent=True)
    if not isinstance(content, dict):
        return jsonify({"Error": "Invalid Request"}), 400
    required = ("username", "password", "first_name", "last_name", "email")
    if not all(isinstance(content.get(k), str) and content[k].strip() for k in required):
        return jsonify({"Error": "Missing required fields"}), 400

    cust = Customer(
        first_name=content["first_name"].strip(),
        last_name=content["last_name"].strip(),
        email=content["email"].strip(),
        username=content["username"].strip(),
        password_hash=generate_password_hash(content["password"], method="scrypt"),
        ccn=str(content.get("ccn", ""))[:32] or None,
        owner_id=g.user.id,
    )
    db.session.add(cust)
    db.session.commit()
    _write_audit(g.user.username, "/register/customer", f"customer:{cust.id}", "allowed")
    return jsonify({"Created": f"Customer: {cust.username} has been created", "id": cust.id}), 201


@app.route("/login", methods=["POST"])
def login():
    content = request.get_json(silent=True)
    if not isinstance(content, dict):
        return jsonify({"Error": "Unable to recognize Input"}), 400
    username = content.get("username")
    password = content.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify({"Error": "Invalid Credentials"}), 401

    auth_user = User.query.filter_by(username=username).first()
    if not auth_user or not check_password_hash(auth_user.password_hash, password):
        _write_audit(username, "/login", username, "denied", "invalid credentials")
        return jsonify({"Error": "Invalid Credentials"}), 401

    auth_token = _issue_jwt(auth_user)
    resp = jsonify({"Authenticated": True, "User": auth_user.username, "Role": auth_user.role})
    resp.headers["Authorization"] = auth_token
    _write_audit(auth_user.username, "/login", auth_user.username, "allowed")
    return resp, 200


@app.route("/fetch/customer", methods=["POST"])
@jwt_required
def fetch_customer():
    content = request.get_json(silent=True)
    if not isinstance(content, dict) or "id" not in content:
        return jsonify({"Error": "Invalid Request"}), 400
    try:
        customer_id = int(content["id"])
    except (TypeError, ValueError):
        return jsonify({"Error": "Invalid customer id"}), 400

    record, code = _authorize_customer(customer_id)
    if code == 404:
        return jsonify({"Error": "No Customer Found"}), 404
    if code == 403:
        return jsonify({"Error": "Forbidden"}), 403
    return jsonify(_serialize_customer(record)), 200


@app.route("/get/<int:cust_id>", methods=["GET"])
@jwt_required
def get_customer(cust_id: int):
    record, code = _authorize_customer(cust_id)
    if code == 404:
        return jsonify({"Error": "No Customer Found"}), 404
    if code == 403:
        return jsonify({"Error": "Forbidden"}), 403
    return jsonify(_serialize_customer(record)), 200


@app.route("/search", methods=["POST"])
@jwt_required
def search_customer():
    content = request.get_json(silent=True)
    if not isinstance(content, dict) or not isinstance(content.get("search"), str):
        return jsonify({"Error": "Invalid Request"}), 400

    search_term = content["search"].strip()
    query = Customer.query.filter_by(username=search_term)
    if g.user.role != "admin":
        query = query.filter_by(owner_id=g.user.id)
    rows = query.all()
    results = [[r.first_name, r.last_name, r.username] for r in rows]
    return jsonify(results), 200


@app.route("/xxe", methods=["GET"])
@admin_required
def xxe_page():
    return render_template("test.html"), 200


@app.route("/xxe_uploader", methods=["POST"])
@admin_required
def xxe_uploader():
    f = request.files.get("file")
    if not f:
        return jsonify({"Error": "No file provided"}), 400
    target, err = _safe_save_upload(f, ALLOWED_DOCX_EXT)
    if err or target is None:
        return jsonify({"Error": err or "Upload failed"}), 400
    try:
        if not _validate_docx_xml_safe(target):
            target.unlink(missing_ok=True)
            _write_audit(g.user.username, "/xxe_uploader", target.name, "denied", "unsafe XML/XXE")
            return jsonify({"Error": "Unsafe or invalid DOCX XML content"}), 400
        document = Document(str(target))
        last_text = document.paragraphs[-1].text if document.paragraphs else ""
    finally:
        target.unlink(missing_ok=True)
    return render_template("view.html", name=last_text), 200


@app.route("/yaml", methods=["GET"])
@admin_required
def yaml_upload():
    return render_template("yaml_test.html"), 200


@app.route("/yaml_hammer", methods=["POST"])
@admin_required
def yaml_hammer():
    f = request.files.get("file")
    if not f:
        return jsonify({"Error": "No file provided"}), 400
    target, err = _safe_save_upload(f, ALLOWED_YAML_EXT)
    if err or target is None:
        return jsonify({"Error": err or "Upload failed"}), 400
    try:
        raw = target.read_text(encoding="utf-8")
        ydata = yaml.safe_load(raw)
    except (yaml.YAMLError, UnicodeDecodeError):
        return jsonify({"Error": "Unsafe or invalid YAML content"}), 400
    finally:
        target.unlink(missing_ok=True)
    return render_template("view.html", name=str(ydata)), 200


with app.app_context():
    _seed_database()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=APP_PORT, debug=False)
