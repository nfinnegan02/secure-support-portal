"""Shared fixtures for the security test suite.

app.py reads its configuration when it is imported, so a throwaway secret key
and database path are set BEFORE the import. Every test then gets a brand-new
database and a cleared login-lockout counter, so tests cannot affect each other.
"""

import logging
import os
import secrets
import tempfile

os.environ["FLASK_SECRET_KEY"] = secrets.token_hex(32)  # test-only, never stored
os.environ["PORTAL_DB_PATH"] = os.path.join(tempfile.mkdtemp(), "import.db")

import pytest  # noqa: E402

import app as portal  # noqa: E402

PASSWORDS = {
    "alice": "AliceDemo123!",
    "bob": "BobDemo123!",
    "support": "SupportDemo123!",
}


@pytest.fixture(autouse=True)
def fresh_app(tmp_path, monkeypatch):
    """Fresh seeded database and empty lockout table for every test."""
    monkeypatch.setattr(portal, "DB_PATH", str(tmp_path / "portal.db"))
    portal.init_db()
    if hasattr(portal, "_failed_logins"):  # W12 lockout table (absent in the starter)
        portal._failed_logins.clear()
    portal.app.config["TESTING"] = True
    yield portal


@pytest.fixture
def client():
    """A browser with no session (not logged in)."""
    return portal.app.test_client()


@pytest.fixture
def login():
    """login("alice") -> a test client logged in as that demo user."""
    def _login(username, password=None, ip="127.0.0.1"):
        c = portal.app.test_client()
        r = c.post(
            "/login",
            data={"username": username, "password": password or PASSWORDS[username]},
            environ_base={"REMOTE_ADDR": ip},
        )
        assert r.status_code == 302, f"login as {username} failed"
        return c
    return _login


@pytest.fixture
def db():
    """Run SQL directly against the test database (to check stored values)."""
    def _query(sql, params=(), commit=False):
        with portal.get_db() as conn:
            rows = conn.execute(sql, params).fetchall()
            if commit:
                conn.commit()
        return rows
    return _query


@pytest.fixture
def security_logs(caplog):
    """Capture lines written to the 'security' logger (W13)."""
    if not hasattr(portal, "security_log"):
        pytest.fail("no security logger in app.py (W13 not implemented)")
    portal.security_log.addHandler(caplog.handler)
    caplog.set_level(logging.INFO, logger="security")
    yield caplog
    portal.security_log.removeHandler(caplog.handler)
