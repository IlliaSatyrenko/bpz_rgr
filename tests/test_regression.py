"""Functional & security regression tests for we45/Vulnerable-Flask-App (Variant 17).

Runs strictly against the local isolated stand at http://127.0.0.1:5050.
- Before (unmodified upstream we45): 4 functional PASSED, 10 security FAILED (RED)
- After  (hardened version):         14 PASSED (GREEN)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import time

import requests

BASE_URL = os.environ.get("BASE_URL") or os.environ.get("TARGET_URL") or "http://127.0.0.1:5050"
TARGET_STATE = os.environ.get("TARGET_STATE", "after").lower()
ROOT = Path(__file__).resolve().parent.parent


def _load_env() -> dict[str, str]:
    vals: dict[str, str] = {}
    env_file = ROOT / ".env"
    if env_file.exists():
        for raw in env_file.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            vals[k.strip()] = v.strip()
    return vals


ENV = _load_env()


def _admin_creds() -> tuple[str, str]:
    if TARGET_STATE == "before":
        return "admin", "admin123"
    return (
        os.environ.get("APP_ADMIN_USER") or ENV.get("APP_ADMIN_USER") or "admin",
        os.environ.get("APP_ADMIN_PASSWORD") or ENV.get("APP_ADMIN_PASSWORD") or "admin123",
    )


def _user_creds() -> tuple[str, str]:
    return (
        os.environ.get("APP_DEMO_USER") or ENV.get("APP_DEMO_USER") or "alice",
        os.environ.get("APP_DEMO_PASSWORD") or ENV.get("APP_DEMO_PASSWORD") or "AliceLab!2026#Safe",
    )


def _login(username: str, password: str) -> str:
    resp = requests.post(
        f"{BASE_URL}/login",
        json={"username": username, "password": password},
        timeout=5,
    )
    assert resp.status_code == 200, f"Login failed for {username}: {resp.status_code} {resp.text}"
    tok = resp.headers.get("Authorization")
    assert tok, "Missing Authorization JWT header"
    return tok


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _forge_hs256_jwt(payload: dict, secret: str) -> str:
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    body = _b64url(json.dumps(payload).encode("utf-8"))
    msg = f"{header}.{body}".encode("ascii")
    sig = _b64url(hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).digest())
    return f"{header}.{body}.{sig}"


def _forge_none_jwt(payload: dict) -> str:
    header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
    body = _b64url(json.dumps(payload).encode("utf-8"))
    return f"{header}.{body}."


def _default_claims(username: str = "admin", sub: str = "1") -> dict:
    now = int(time.time())
    return {"sub": sub, "user": username, "iss": "we45", "iat": now, "nbf": now, "exp": now + 3600}


# --- Functional smoke tests (must PASS on BOTH before and after) ---


def test_01_index_endpoint():
    resp = requests.get(f"{BASE_URL}/", timeout=5)
    assert resp.status_code == 200


def test_02_login_returns_jwt():
    user, pwd = _admin_creds()
    tok = _login(user, pwd)
    assert tok.count(".") == 2


def test_03_fetch_customer_authorized():
    user, pwd = _admin_creds()
    tok = _login(user, pwd)
    resp = requests.post(
        f"{BASE_URL}/fetch/customer",
        json={"id": 1},
        headers={"Authorization": tok},
        timeout=5,
    )
    assert resp.status_code == 200
    assert resp.json()["id"] == 1


def test_04_search_customer_legitimate():
    user, pwd = _admin_creds()
    tok = _login(user, pwd)
    resp = requests.post(
        f"{BASE_URL}/search",
        json={"search": "dleon"},
        headers={"Authorization": tok},
        timeout=5,
    )
    assert resp.status_code == 200
    assert any("dleon" in row for row in resp.json())


# --- Security regression tests (must FAIL on before, PASS on after) ---


def test_05_vuln01_unsigned_jwt_alg_none_blocked():
    """VULN-01 (CWE-347): /get/<id> must reject unsigned alg=none JWT tokens."""
    forged = _forge_none_jwt(_default_claims())
    resp = requests.get(f"{BASE_URL}/get/1", headers={"Authorization": forged}, timeout=5)
    assert resp.status_code in (401, 403)
    assert "cc_num" not in resp.text


def test_06_vuln02_idor_other_customer_blocked():
    """VULN-02 (CWE-639): Low-privilege user must not read another user's customer record."""
    if TARGET_STATE == "before":
        uname = f"u_{secrets.token_hex(4)}"
        pwd = f"P_{secrets.token_hex(6)}"
        reg = requests.post(
            f"{BASE_URL}/register/user",
            json={"username": uname, "password": pwd},
            timeout=5,
        )
        # On upstream Python 2.7, /register/user inserts MD5 hash while /login checks plaintext;
        # fallback to forged valid-iss token for a non-existent low-priv user to test object-level check.
        tok = _forge_hs256_jwt(_default_claims(username=uname, sub="999"), "secret")
        assert reg.status_code in (200, 201, 404)
    else:
        uname, pwd = _user_creds()
        tok = _login(uname, pwd)
        own = requests.get(f"{BASE_URL}/get/1", headers={"Authorization": tok}, timeout=5)
        assert own.status_code == 200

    other_get = requests.get(f"{BASE_URL}/get/2", headers={"Authorization": tok}, timeout=5)
    assert other_get.status_code == 403
    assert "cc_num" not in other_get.text

    other_post = requests.post(
        f"{BASE_URL}/fetch/customer",
        json={"id": 2},
        headers={"Authorization": tok},
        timeout=5,
    )
    assert other_post.status_code == 403
    assert "cc_num" not in other_post.text


def test_07_vuln03_forged_jwt_hardcoded_secret_blocked():
    """VULN-03 (CWE-798): JWT forged with upstream hardcoded key 'secret' must be rejected."""
    forged = _forge_hs256_jwt(_default_claims(), "secret")
    resp = requests.post(
        f"{BASE_URL}/fetch/customer",
        json={"id": 1},
        headers={"Authorization": forged},
        timeout=5,
    )
    assert resp.status_code in (401, 403)
    assert "cc_num" not in resp.text


def test_08_vuln04_unauthenticated_yaml_rce_blocked():
    """VULN-04 (CWE-306 / CWE-502): /yaml_hammer must require admin and reject unsafe YAML."""
    payload = b"!!python/object/apply:subprocess.check_output [['id']]"
    unauth = requests.post(
        f"{BASE_URL}/yaml_hammer",
        files={"file": ("poc.yml", payload, "application/x-yaml")},
        timeout=5,
    )
    assert unauth.status_code in (401, 403)
    assert "uid=" not in unauth.text

    if TARGET_STATE == "after":
        user, pwd = _admin_creds()
        tok = _login(user, pwd)
        as_admin = requests.post(
            f"{BASE_URL}/yaml_hammer",
            headers={"Authorization": tok},
            files={"file": ("poc.yml", payload, "application/x-yaml")},
            timeout=5,
        )
        assert as_admin.status_code == 400
        assert "uid=" not in as_admin.text


def test_09_vuln05_sqli_search_blocked():
    """VULN-05 (CWE-89): SQL injection in /search must not dump user table or return SQL errors."""
    user, pwd = _admin_creds()
    tok = _login(user, pwd)
    sqli = "' UNION SELECT username, password, 'x' FROM user --"
    resp = requests.post(
        f"{BASE_URL}/search",
        json={"search": sqli},
        headers={"Authorization": tok},
        timeout=5,
    )
    assert "admin123" not in resp.text
    assert resp.status_code in (200, 400)
    if resp.status_code == 200:
        assert resp.json() == []


def test_10_vuln06_ssti_404_blocked():
    """VULN-06 (CWE-1336): 404 handler must not evaluate Jinja2 expressions or leak config."""
    r_math = requests.get(f"{BASE_URL}/%7B%7B7*7%7D%7D", timeout=5)
    assert r_math.status_code == 404
    assert "/49" not in r_math.text

    r_cfg = requests.get(f"{BASE_URL}/%7B%7Bconfig%7D%7D", timeout=5)
    assert r_cfg.status_code == 404
    assert "SECRET_KEY_HMAC" not in r_cfg.text
    assert "F12Zr47j" not in r_cfg.text


def test_11_companion_unauth_xxe_endpoints_blocked():
    """Companion (CWE-306 / CWE-611): /xxe upload page must require admin JWT."""
    r_xxe = requests.get(f"{BASE_URL}/xxe", timeout=5)
    assert r_xxe.status_code in (401, 403)


def test_12_companion_unauth_yaml_and_role_escalation_blocked():
    """Companion (CWE-306 / CWE-915): /yaml requires admin JWT; /register/user blocks role='admin'."""
    r_yaml = requests.get(f"{BASE_URL}/yaml", timeout=5)
    assert r_yaml.status_code in (401, 403)
    if TARGET_STATE == "after":
        uname = f"reg_{secrets.token_hex(4)}"
        resp = requests.post(
            f"{BASE_URL}/register/user",
            json={"username": uname, "password": "StrongPassword!2026", "role": "admin"},
            timeout=5,
        )
        assert resp.status_code in (400, 403)


def test_13_companion_index_no_url_map_leak():
    """Companion (CWE-200): GET / must not enumerate internal admin endpoints."""
    resp = requests.get(f"{BASE_URL}/", timeout=5)
    assert resp.status_code == 200
    assert "/xxe_uploader" not in resp.text
    assert "/yaml_hammer" not in resp.text


def test_14_companion_ccn_masked():
    """Companion (CWE-200): Credit card numbers returned by API must be masked."""
    user, pwd = _admin_creds()
    tok = _login(user, pwd)
    resp = requests.post(
        f"{BASE_URL}/fetch/customer",
        json={"id": 1},
        headers={"Authorization": tok},
        timeout=5,
    )
    assert resp.status_code == 200
    ccn = resp.json().get("cc_num", "")
    assert ccn.startswith("****-****-****-"), f"Unmasked CCN leaked: {ccn}"
