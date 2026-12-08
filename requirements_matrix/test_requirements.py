import os
import re
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlparse

import pytest
import requests

import auth
from app import create_app

BASE_URL = os.getenv("TARGET_URL", "http://127.0.0.1:8000").rstrip("/")
DEFAULT_DB = Path("instance/portal.db")
CSRF_RE = re.compile(r'name=["\']csrf_token["\'][^>]*value=["\']([^"\']+)["\']')


def extract_csrf(html: str) -> str:
    match = CSRF_RE.search(html)
    assert match, "Expected a hidden csrf_token input in HTML response"
    return match.group(1)


def get_login_page(client: requests.Session) -> str:
    resp = client.get(f"{BASE_URL}/login", allow_redirects=True)
    assert resp.status_code == 200
    return extract_csrf(resp.text)


def login(username: str, password: str) -> tuple[requests.Session, requests.Response]:
    client = requests.Session()
    token = get_login_page(client)
    resp = client.post(
        f"{BASE_URL}/login",
        data={"username": username, "password": password, "csrf_token": token},
        allow_redirects=False,
    )
    return client, resp


def _resolve_db_path() -> Path | None:
    env_db = os.getenv("PORTAL_DB")
    if env_db:
        p = Path(env_db)
        return p if p.exists() else None
    return DEFAULT_DB if DEFAULT_DB.exists() else None


def test_sr01_authenticated_session_only_after_valid_credentials():
    """SR-01: Failed login returns 401 and does not grant access to /dashboard."""
    client = requests.Session()
    token = get_login_page(client)

    bad_resp = client.post(
        f"{BASE_URL}/login",
        data={"username": "user1", "password": "WrongPassword!", "csrf_token": token},
        allow_redirects=False,
    )
    assert bad_resp.status_code == 401

    dash_after_fail = client.get(f"{BASE_URL}/dashboard", allow_redirects=False)
    assert dash_after_fail.status_code == 302
    assert "/login" in urlparse(dash_after_fail.headers.get("Location", "")).path

    good_client, good_resp = login("user1", "User1Pass!")
    assert good_resp.status_code == 302
    assert urlparse(good_resp.headers.get("Location", "")).path == "/dashboard"

    dash_after_success = good_client.get(f"{BASE_URL}/dashboard", allow_redirects=False)
    assert dash_after_success.status_code == 302
    assert "/students/1" in urlparse(dash_after_success.headers.get("Location", "")).path


def test_sr02_passwords_stored_as_salted_pbkdf2_hashes():
    """SR-02: Stored password hashes use pbkdf2:sha256:600000 with per-user salts."""
    db_path = _resolve_db_path()
    if db_path is None:
        pytest.skip("SQLite database not found locally; set PORTAL_DB or run the app once first.")

    conn = sqlite3.connect(f"file:{db_path.resolve()}?mode=ro", uri=True)
    try:
        rows = conn.execute("SELECT username, password_hash FROM users").fetchall()
    finally:
        conn.close()

    assert len(rows) >= 3
    hashes = []
    for username, pw_hash in rows:
        assert pw_hash.startswith("pbkdf2:sha256:600000$"), f"Unexpected hash format for {username}"
        parts = pw_hash.split("$")
        assert len(parts) == 3 and len(parts[1]) >= 8, f"Missing/short salt for {username}"
        for known_plain in ("User1Pass!", "User2Pass!", "AdminPass!"):
            assert known_plain not in pw_hash
        hashes.append(parts[1])

    assert len(set(hashes)) == len(hashes), "Expected distinct salts per user"


def test_sr03_new_256bit_session_id_on_login_and_old_session_destroyed():
    """SR-03: Login issues a new 256-bit sid and invalidates the pre-login sid."""
    client = requests.Session()
    token = get_login_page(client)
    pre_sid = client.cookies.get("sid")
    assert pre_sid

    resp = client.post(
        f"{BASE_URL}/login",
        data={"username": "user1", "password": "User1Pass!", "csrf_token": token},
        allow_redirects=False,
    )
    assert resp.status_code == 302

    post_sid = client.cookies.get("sid")
    assert post_sid
    assert post_sid != pre_sid
    # secrets.token_urlsafe(32) encodes 32 bytes (256 bits) into ~43 base64url chars
    assert len(post_sid) >= 40

    replayed_pre = requests.Session()
    replayed_pre.cookies.set("sid", pre_sid)
    check = replayed_pre.get(f"{BASE_URL}/dashboard", allow_redirects=False)
    assert check.status_code == 302
    assert "/login" in urlparse(check.headers.get("Location", "")).path


def test_sr04_rejects_missing_invalid_or_expired_sessions(tmp_path, monkeypatch):
    """SR-04: Missing, unknown, or >=30-minute-old sessions are rejected."""
    # 1. Missing and unknown session cookies against live server
    anon = requests.Session()
    r_missing = anon.get(f"{BASE_URL}/dashboard", allow_redirects=False)
    assert r_missing.status_code == 302
    assert "/login" in urlparse(r_missing.headers.get("Location", "")).path

    bogus = requests.Session()
    bogus.cookies.set("sid", "nonexistent-session-token-value")
    r_bogus = bogus.get(f"{BASE_URL}/students/1", allow_redirects=False)
    assert r_bogus.status_code == 302
    assert "/login" in urlparse(r_bogus.headers.get("Location", "")).path

    # 2. 30-minute expiration check using an isolated temp DB + mocked clock
    app = create_app(tmp_path / "sr04_expiry.db")
    flask_client = app.test_client()

    base_now = 1_800_000_000.0
    monkeypatch.setattr(auth.time, "time", lambda: base_now)

    page = flask_client.get("/login")
    csrf = extract_csrf(page.get_data(as_text=True))
    login_resp = flask_client.post(
        "/login",
        data={"username": "user1", "password": "User1Pass!", "csrf_token": csrf},
    )
    assert login_resp.status_code == 302

    # Still valid at 29 minutes 59 seconds
    monkeypatch.setattr(auth.time, "time", lambda: base_now + (30 * 60) - 1)
    active_check = flask_client.get("/students/1")
    assert active_check.status_code == 200

    # Expired at 30 minutes
    monkeypatch.setattr(auth.time, "time", lambda: base_now + (30 * 60))
    expired_check = flask_client.get("/students/1")
    assert expired_check.status_code == 302
    assert "/login" in urlparse(expired_check.headers.get("Location", "")).path


def test_sr05_logout_invalidates_session_immediately():
    """SR-05: POST /logout deletes the session so replaying old sid redirects to /login."""
    client, resp = login("user1", "User1Pass!")
    assert resp.status_code == 302
    active_sid = client.cookies.get("sid")
    assert active_sid

    student_page = client.get(f"{BASE_URL}/students/1", allow_redirects=True)
    assert student_page.status_code == 200
    csrf = extract_csrf(student_page.text)

    logout_resp = client.post(f"{BASE_URL}/logout", data={"csrf_token": csrf}, allow_redirects=False)
    assert logout_resp.status_code == 302
    assert "/login" in urlparse(logout_resp.headers.get("Location", "")).path

    replay = requests.Session()
    replay.cookies.set("sid", active_sid)
    after_logout = replay.get(f"{BASE_URL}/students/1", allow_redirects=False)
    assert after_logout.status_code == 302
    assert "/login" in urlparse(after_logout.headers.get("Location", "")).path


def test_sr06_standard_user_can_view_only_own_record():
    """SR-06: user1 can view /students/1 (200) but gets 403 on /students/2."""
    client, resp = login("user1", "User1Pass!")
    assert resp.status_code == 302

    own = client.get(f"{BASE_URL}/students/1", allow_redirects=False)
    assert own.status_code == 200
    assert "Alex Rivera" in own.text

    other = client.get(f"{BASE_URL}/students/2", allow_redirects=False)
    assert other.status_code == 403


def test_sr07_standard_user_updates_only_own_name_and_email():
    """SR-07: user1 can update own name/email, extra fields are ignored, and /students/2/profile is 403."""
    client, resp = login("user1", "User1Pass!")
    assert resp.status_code == 302

    # Attempt to modify another student's profile -> 403
    page = client.get(f"{BASE_URL}/students/1", allow_redirects=True)
    assert page.status_code == 200
    csrf = extract_csrf(page.text)

    other_update = client.post(
        f"{BASE_URL}/students/2/profile",
        data={
            "name": "Hacked Name",
            "email": "hacked@example.edu",
            "csrf_token": csrf,
        },
        allow_redirects=False,
    )
    assert other_update.status_code == 403

    # Update own profile with extra mass-assignment-style fields
    upd = client.post(
        f"{BASE_URL}/students/1/profile",
        data={
            "name": "Alex Rivera Updated",
            "email": "alex.updated@example.edu",
            "role": "admin",
            "id": "2",
            "csrf_token": csrf,
        },
        allow_redirects=False,
    )
    assert upd.status_code == 302

    after = client.get(f"{BASE_URL}/students/1", allow_redirects=False)
    assert after.status_code == 200
    assert "Alex Rivera Updated" in after.text
    assert "alex.updated@example.edu" in after.text
    # Ensure user1 still cannot access user2 after submitting role=admin
    assert client.get(f"{BASE_URL}/students/2", allow_redirects=False).status_code == 403


def test_sr08_only_administrators_modify_grades():
    """SR-08: Non-admin gets 403 on POST /grades/<id>; admin can update valid grades."""
    student_client, s_resp = login("user1", "User1Pass!")
    assert s_resp.status_code == 302
    s_page = student_client.get(f"{BASE_URL}/students/1", allow_redirects=True)
    s_csrf = extract_csrf(s_page.text)

    student_grade_attempt = student_client.post(
        f"{BASE_URL}/grades/1",
        data={"grade": "A", "csrf_token": s_csrf},
        allow_redirects=False,
    )
    assert student_grade_attempt.status_code == 403

    admin_client, a_resp = login("admin", "AdminPass!")
    assert a_resp.status_code == 302
    dash = admin_client.get(f"{BASE_URL}/dashboard", allow_redirects=False)
    assert dash.status_code == 200
    a_csrf = extract_csrf(dash.text)

    admin_grade_update = admin_client.post(
        f"{BASE_URL}/grades/1",
        data={"grade": "A-", "csrf_token": a_csrf},
        allow_redirects=False,
    )
    assert admin_grade_update.status_code == 302
    assert urlparse(admin_grade_update.headers.get("Location", "")).path == "/dashboard"
