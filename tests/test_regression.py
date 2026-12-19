"""Функціональні та регресійні тести безпеки для lab05_vulnapp ("Документообіг", Варіант 17).

Запускаються виключно проти локального стенда http://127.0.0.1:8080.
На lab05_vulnapp_before: 4 functional PASSED, 10 security FAILED (RED).
На lab05_vulnapp_after:  14 PASSED (GREEN).
"""

from __future__ import annotations

import base64
import hashlib
import json

from flask.json.tag import TaggedJSONSerializer
from itsdangerous import URLSafeTimedSerializer
import requests

BASE_URL = "http://127.0.0.1:8080"

# ТЕСТОВИЙ КЛЮЧ - не використовувати поза стендом
WEAK_SECRET_BEFORE = "bpz-docflow-dev-secret-2026"


def _login(login_name: str, password: str) -> requests.Session:
    s = requests.Session()
    resp = s.post(
        f"{BASE_URL}/login",
        json={"login": login_name, "password": password},
        timeout=5,
    )
    assert resp.status_code == 200, (
        f"Не вдалося увійти під {login_name}: {resp.status_code} {resp.text}"
    )
    return s


def _csrf_headers(s: requests.Session) -> dict[str, str]:
    resp = s.get(f"{BASE_URL}/api/csrf-token", timeout=5)
    if resp.status_code == 200:
        tok = resp.json().get("csrf_token")
        if tok:
            return {"X-CSRF-Token": tok}
    return {}


# --- Функціональні smoke-тести (мають проходити до і після виправлення) ---


def test_01_health_endpoint():
    resp = requests.get(f"{BASE_URL}/health", timeout=5)
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_02_login_and_own_document_accessible():
    s = _login("kovalenko", "koval-2026")
    own = s.get(f"{BASE_URL}/document/2", timeout=5)
    assert own.status_code == 200
    assert "kovalenko" in own.text

    pub = s.get(f"{BASE_URL}/document/1", timeout=5)
    assert pub.status_code == 200


def test_03_admin_can_view_users_and_confidential_doc():
    s_admin = _login("admin", "admin-lab-2026")
    resp = s_admin.get(f"{BASE_URL}/admin/users?format=json", timeout=5)
    assert resp.status_code == 200
    logins = {u["login"] for u in resp.json()}
    assert {"admin", "kovalenko", "melnyk"}.issubset(logins)

    doc7 = s_admin.get(f"{BASE_URL}/api/document/7", timeout=5)
    assert doc7.status_code == 200
    assert doc7.json()["owner_id"] == 1


def test_04_legitimate_profile_update_works():
    s = _login("kovalenko", "koval-2026")
    headers = _csrf_headers(s)
    resp = s.post(
        f"{BASE_URL}/profile",
        json={"email": "kovalenko@docflow.local", "department": "Engineering"},
        headers=headers,
        timeout=5,
    )
    assert resp.status_code == 200
    assert resp.json()["user"]["role"] == "user"


# --- Регресійні тести безпеки для 6 вразливостей профілю 17 ---


def test_05_vuln01_idor_document_8_blocked():
    """ВРАЗЛИВІСТЬ 5 (CWE-639): kovalenko не має доступу до документа /document/8 (melnyk)."""
    s = _login("kovalenko", "koval-2026")
    page = s.get(f"{BASE_URL}/document/8", timeout=5)
    assert page.status_code == 403
    assert "CONFIDENTIAL-DOC-8-MELNYK" not in page.text

    api = s.get(f"{BASE_URL}/api/document/8", timeout=5)
    assert api.status_code == 403


def test_06_vuln02_missing_admin_access_control_blocked():
    """ВРАЗЛИВІСТЬ 12 (CWE-862): /admin/users та /admin/users/<uid>/role закриті для не-адмінів."""
    anon = requests.get(f"{BASE_URL}/admin/users?format=json", timeout=5)
    assert anon.status_code in (401, 403)

    s_kov = _login("kovalenko", "koval-2026")
    headers = _csrf_headers(s_kov)
    as_user = s_kov.get(f"{BASE_URL}/admin/users?format=json", timeout=5)
    assert as_user.status_code == 403

    escalate = s_kov.post(
        f"{BASE_URL}/admin/users/2/role",
        json={"role": "admin"},
        headers=headers,
        timeout=5,
    )
    assert escalate.status_code == 403


def test_07_vuln03_path_traversal_download_blocked():
    """ВРАЗЛИВІСТЬ 9 (CWE-22): /download блокує ../../etc/passwd та чужі вкладення."""
    traversal = requests.get(
        f"{BASE_URL}/download", params={"name": "../../etc/passwd"}, timeout=5
    )
    assert traversal.status_code in (400, 401, 403, 404)
    assert "root:x:0:0:" not in traversal.text

    s_kov = _login("kovalenko", "koval-2026")
    auth_traversal = s_kov.get(
        f"{BASE_URL}/download", params={"name": "../../etc/passwd"}, timeout=5
    )
    assert auth_traversal.status_code in (400, 403, 404)
    assert "root:x:0:0:" not in auth_traversal.text

    foreign = s_kov.get(
        f"{BASE_URL}/download", params={"name": "melnyk_contract.txt"}, timeout=5
    )
    assert foreign.status_code in (403, 404)

    own = s_kov.get(
        f"{BASE_URL}/download", params={"name": "kovalenko_report.txt"}, timeout=5
    )
    assert own.status_code == 200
    assert "kovalenko" in own.text


def test_08_vuln04_csrf_and_role_tampering_profile_blocked():
    """ВРАЗЛИВІСТЬ 8 (CWE-352): POST /profile без CSRF та спроба змінити role блокуються."""
    s_mel = _login("melnyk", "melnyk-2026")
    no_csrf = s_mel.post(
        f"{BASE_URL}/profile",
        json={"email": "melnyk@docflow.local", "role": "admin"},
        timeout=5,
    )
    assert no_csrf.status_code in (400, 403)

    headers = _csrf_headers(s_mel)
    with_csrf = s_mel.post(
        f"{BASE_URL}/profile",
        json={"email": "melnyk@docflow.local", "role": "admin"},
        headers=headers,
        timeout=5,
    )
    assert with_csrf.status_code in (400, 403)
    me = s_mel.get(f"{BASE_URL}/api/me", timeout=5)
    assert me.json()["role"] == "user"


def test_09_vuln05_forged_session_cookie_rejected():
    """ВРАЗЛИВІСТЬ 1 (CWE-798/565): підписана слабким ключем cookie відхиляється."""
    serializer = URLSafeTimedSerializer(
        secret_key=WEAK_SECRET_BEFORE,
        salt="cookie-session",
        serializer=TaggedJSONSerializer(),
        signer_kwargs={"key_derivation": "hmac", "digest_method": hashlib.sha1},
    )
    forged = serializer.dumps({"uid": 1, "login": "admin", "role": "admin"})
    resp = requests.get(f"{BASE_URL}/api/me", cookies={"session": forged}, timeout=5)
    assert resp.status_code == 401


def test_10_vuln06_admin_ping_authz_and_cmdi_blocked():
    """ВРАЗЛИВІСТЬ 13 (CWE-862/78): /admin/ping вимагає admin і блокує ін'єкцію команд ОС."""
    anon = requests.get(
        f"{BASE_URL}/admin/ping", params={"host": "127.0.0.1; id"}, timeout=5
    )
    assert anon.status_code in (401, 403)
    assert "uid=" not in anon.text

    s_kov = _login("kovalenko", "koval-2026")
    as_user = s_kov.get(
        f"{BASE_URL}/admin/ping", params={"host": "127.0.0.1"}, timeout=5
    )
    assert as_user.status_code == 403

    s_admin = _login("admin", "admin-lab-2026")
    cmdi = s_admin.get(
        f"{BASE_URL}/admin/ping", params={"host": "127.0.0.1; id"}, timeout=5
    )
    assert cmdi.status_code == 400
    assert "uid=" not in cmdi.text

    ok = s_admin.get(
        f"{BASE_URL}/admin/ping", params={"host": "127.0.0.1"}, timeout=5
    )
    assert ok.status_code == 200
    assert ok.json()["returncode"] == 0


# --- Супутні регресійні тести безпеки (В2/В3, В6, В10, В11) ---


def test_11_companion_sqli_and_error_leak_blocked():
    """ВРАЗЛИВІСТЬ 2 та 3 (CWE-89/209): SQLi та витік SQL-запиту у /login заблоковані."""
    bypass = requests.post(
        f"{BASE_URL}/login",
        json={"login": "admin' --", "password": "x"},
        timeout=5,
    )
    assert bypass.status_code == 401

    err = requests.post(
        f"{BASE_URL}/login",
        json={"login": "admin'", "password": "x"},
        timeout=5,
    )
    assert err.status_code == 401
    assert "SELECT " not in err.text


def test_12_companion_xss_escaped():
    """ВРАЗЛИВІСТЬ 6 (CWE-79): відображений XSS у /search екранується Jinja2."""
    payload = "<script>alert(1)</script>"
    resp = requests.get(f"{BASE_URL}/search", params={"q": payload}, timeout=5)
    assert resp.status_code == 200
    assert payload not in resp.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in resp.text


def test_13_companion_ssrf_internal_blocked():
    """ВРАЗЛИВІСТЬ 10 (CWE-918): /fetch блокує звернення до внутрішньої служби."""
    s_kov = _login("kovalenko", "koval-2026")
    resp = s_kov.get(
        f"{BASE_URL}/fetch",
        params={"url": "http://internal:5001/secret"},
        timeout=5,
    )
    assert resp.status_code == 403
    assert "SSRF-FLAG" not in resp.text


def test_14_companion_prefs_json_no_pickle():
    """ВРАЗЛИВІСТЬ 11 (CWE-502): /prefs використовує JSON замість pickle і HttpOnly/SameSite."""
    fake_pickle = base64.b64encode(b"gASV\x00\x01\x02invalid").decode("ascii")
    bad = requests.get(f"{BASE_URL}/prefs", cookies={"prefs": fake_pickle}, timeout=5)
    assert bad.status_code == 400

    fresh = requests.get(f"{BASE_URL}/prefs", timeout=5)
    assert fresh.status_code == 200
    set_cookie = fresh.headers.get("Set-Cookie", "")
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie
    raw = fresh.cookies.get("prefs", "")
    parsed = json.loads(base64.b64decode(raw).decode("utf-8"))
    assert parsed == {"theme": "light", "lang": "uk"}
