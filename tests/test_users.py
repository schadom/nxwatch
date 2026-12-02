"""User management: first admin, sign-in, roles, password rules and protections."""

import re

import pytest
from fastapi.testclient import TestClient

from nxwatch import auth, config, db
from tests.conftest import ADMIN_PASSWORD


def new_client(app_env):
    """A second, signed-out browser on the same app."""
    return TestClient(app_env.app)


def sign_in(client, username, password):
    return client.post("/login", data={"username": username, "password": password}, follow_redirects=False)


def test_password_hash_is_argon2id():
    h = auth.hash_password("correct horse battery staple")
    assert h.startswith("$argon2id$")
    assert "correct horse" not in h


def test_first_admin_gets_random_password(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "nxwatch.db")
    monkeypatch.setattr(config, "USERNAME", "")
    monkeypatch.setattr(config, "PASSWORD", "")
    db.init()
    auth.ensure_admin()
    out = capsys.readouterr().out
    password = re.search(r"Password: (\S+)", out).group(1)
    assert len(password) >= 20 and "Username: admin" in out
    with db.session() as conn:
        user = auth.authenticate(conn, "admin", password)
        assert user["role"] == "admin" and user["must_change"] == 1
    # A second start doesn't create or print anything.
    auth.ensure_admin()
    assert "Password:" not in capsys.readouterr().out


def test_signed_out_users_are_redirected(app_env):
    c = new_client(app_env)
    r = c.get("/domains?tab=free", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/login?next=")
    assert c.get("/api/jobs").status_code == 401
    assert c.post("/settings/notify", data={}).status_code == 401
    assert c.get("/healthz").status_code == 200
    assert c.get("/static/style.css").status_code == 200


def test_wrong_password_and_rate_limit(app_env):
    c = new_client(app_env)
    for _ in range(10):
        r = sign_in(c, "admin", "wrong-password-123")
        assert r.status_code == 200 and "password don&#39;t match" in r.text
    r = sign_in(c, "admin", ADMIN_PASSWORD)
    assert r.status_code == 429


def test_open_redirect_blocked(app_env):
    c = new_client(app_env)
    r = c.post("/login", data={"username": "admin", "password": ADMIN_PASSWORD, "next": "//evil.example"},
               follow_redirects=False)
    assert r.headers["location"] == "/"


def test_session_cookie_flags(app_env):
    c = new_client(app_env)
    r = sign_in(c, "admin", ADMIN_PASSWORD)
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie


def test_readonly_user_can_view_but_not_change(app_env):
    r = app_env.post("/users/create", data={
        "username": "viewer", "role": "readonly", "password_mode": "set", "password": "viewer-password-1",
    }, follow_redirects=False)
    assert r.status_code == 303
    c = new_client(app_env)
    assert sign_in(c, "viewer", "viewer-password-1").status_code == 303
    for page in ("/", "/domains", "/jobs", "/watches", "/settings", "/account"):
        assert c.get(page).status_code == 200, page
    page = c.get("/settings").text
    assert "read-only account" in page and "Save settings" not in page and "User management" not in page
    assert c.get("/users").status_code == 403
    for path in ("/settings/notify", "/watches/save", "/jobs/start", "/users/create", "/settings/resolvers/test"):
        assert c.post(path, data={}).status_code == 403, path
    # Their own password is allowed.
    r = c.post("/account/password", data={"current": "viewer-password-1", "new": "a-new-viewer-pass", "confirm": "a-new-viewer-pass"},
               follow_redirects=False)
    assert r.status_code == 303 and "Password+changed" in r.headers["location"]


def test_generated_password_shown_once_and_must_change(app_env):
    r = app_env.post("/users/create", data={"username": "ops", "role": "admin", "password_mode": "generate", "must_change": "1"})
    assert r.status_code == 200
    password = re.search(r'<code id="new-password">([^<]+)</code>', r.text).group(1)
    assert "no-store" in r.headers["cache-control"]
    assert password not in app_env.get("/users").text  # not shown again

    c = new_client(app_env)
    r = sign_in(c, "ops", password)
    assert r.headers["location"] == "/account"
    assert c.get("/domains", follow_redirects=False).headers["location"] == "/account"
    r = c.post("/account/password", data={"current": password, "new": "short", "confirm": "short"}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    r = c.post("/account/password", data={"current": password, "new": "ops-chosen-password", "confirm": "ops-chosen-password"},
               follow_redirects=False)
    assert r.headers["location"].startswith("/?msg=")
    assert c.get("/domains").status_code == 200


def test_last_admin_is_protected(app_env):
    with db.session() as conn:
        admin_id = conn.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
    r = app_env.post(f"/users/{admin_id}/role", data={"role": "readonly"}, follow_redirects=False)
    assert "at+least+one+admin" in r.headers["location"]
    r = app_env.post(f"/users/{admin_id}/delete", follow_redirects=False)
    assert "own+account" in r.headers["location"]
    with db.session() as conn:
        with pytest.raises(auth.AuthError):
            auth.delete_user(conn, admin_id)


def test_reset_signs_user_out(app_env):
    app_env.post("/users/create", data={"username": "temp", "role": "readonly", "password_mode": "set",
                                        "password": "temp-password-123"})
    c = new_client(app_env)
    sign_in(c, "temp", "temp-password-123")
    assert c.get("/", follow_redirects=False).status_code == 200
    with db.session() as conn:
        uid = conn.execute("SELECT id FROM users WHERE username='temp'").fetchone()[0]
    app_env.post(f"/users/{uid}/reset")
    assert c.get("/", follow_redirects=False).status_code == 303  # session ended


def test_duplicate_and_invalid_usernames(app_env):
    r = app_env.post("/users/create", data={"username": "ADMIN", "role": "readonly", "password_mode": "generate"},
                     follow_redirects=False)
    assert "already+taken" in r.headers["location"]
    r = app_env.post("/users/create", data={"username": "<script>", "role": "readonly", "password_mode": "generate"},
                     follow_redirects=False)
    assert "err=" in r.headers["location"]


def test_logout(app_env):
    c = new_client(app_env)
    sign_in(c, "admin", ADMIN_PASSWORD)
    c.post("/logout")
    assert c.get("/", follow_redirects=False).status_code == 303


def test_cli_reset_password(app_env, capsys):
    from nxwatch.__main__ import main

    assert main(["reset-password", "admin"]) == 0
    password = re.search(r"New password for admin: (\S+)", capsys.readouterr().out).group(1)
    with db.session() as conn:
        assert auth.authenticate(conn, "admin", password)
    assert main(["reset-password", "nobody"]) == 1
