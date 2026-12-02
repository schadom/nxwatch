"""Shared test fixtures."""

import pytest

ADMIN_PASSWORD = "admin-password-for-tests"


@pytest.fixture()
def app_env(tmp_path, monkeypatch):
    """A running app with an admin from the environment variables, already signed in."""
    from nxwatch import auth, config

    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "nxwatch.db")
    monkeypatch.setattr(config, "USERNAME", "admin")
    monkeypatch.setattr(config, "PASSWORD", ADMIN_PASSWORD)
    monkeypatch.setattr(auth, "limiter", auth.LoginLimiter())
    from fastapi.testclient import TestClient

    from nxwatch import web

    with TestClient(web.app) as client:
        r = client.post("/login", data={"username": "admin", "password": ADMIN_PASSWORD}, follow_redirects=False)
        assert r.status_code == 303
        yield client
