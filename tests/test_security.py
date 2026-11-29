"""Automated security tests for the Secure Support Portal.

Test IDs (T01-T19) match tests/TEST_PLAN_TEMPLATE.md and the Security Testing section
of the technical report. Each test covers legitimate use and/or an attempt to
bypass a control. Requests are sent directly to the server with Flask's test
client, so browser-side restrictions (required, maxlength, hidden forms,
drop-downs) are bypassed by design.

Run:  pytest            (from the project root, see README "Automated tests")
"""

import ast
import os
import pathlib
import subprocess
import sys
import time
from datetime import timedelta

from flask import Flask
from flask.sessions import SecureCookieSessionInterface

import app as portal

ROOT = pathlib.Path(__file__).resolve().parent.parent
UNION_PAYLOAD = "' UNION SELECT id,id,username||' : '||password,role,role,id,username FROM users--"
OLD_LEAKED_KEY = "local-teaching-secret-change-me"


def ticket_status(db, ticket_id):
    return db("SELECT status FROM tickets WHERE id = ?", (ticket_id,))[0]["status"]


def ticket_count(db):
    return db("SELECT COUNT(*) AS n FROM tickets")[0]["n"]


def forge_cookie(key, data):
    """Sign a session cookie with a given key, as an attacker would."""
    fake = Flask("attacker")
    fake.secret_key = key
    return SecureCookieSessionInterface().get_signing_serializer(fake).dumps(data)


# --------------------------------------------------------------------------
# Authentication and password handling (Task 1: W1, W2, W3)
# --------------------------------------------------------------------------

def test_T01_valid_login_succeeds(client):
    """T01: a legitimate user can log in with the correct password."""
    r = client.post("/login", data={"username": "alice", "password": "AliceDemo123!"})
    assert r.status_code == 302 and r.headers["Location"] == "/tickets"
    assert b"Signed in as alice" in client.get("/tickets").data


def test_T02_invalid_login_rejected(client):
    """T02: wrong password, and unknown username, are both rejected."""
    for username, password in [("alice", "wrong"), ("nobody", "AliceDemo123!")]:
        r = client.post("/login", data={"username": username, "password": password})
        assert r.status_code == 200
        assert b"Login failed" in r.data
    assert client.get("/tickets").status_code == 302  # still not logged in


def test_T03_username_only_or_sql_injection_cannot_log_in(client):
    """T03: knowing (or injecting) a username is not enough to log in."""
    for username in ["alice'--", "alice' --", "' OR '1'='1' --", "' OR 1=1--"]:
        r = client.post("/login", data={"username": username, "password": "anything"})
        assert b"Login failed" in r.data, username
    assert client.get("/tickets").status_code == 302


def test_T01b_passwords_stored_as_salted_hashes(db):
    """W2: no plaintext passwords in the database; identical inputs hash differently."""
    rows = db("SELECT username, password FROM users")
    for row in rows:
        assert row["password"].startswith("scrypt:"), row["username"]
        assert "Demo123" not in row["password"]
    a, b = portal.generate_password_hash("same"), portal.generate_password_hash("same")
    assert a != b  # random salt


# --------------------------------------------------------------------------
# Authorisation and ticket access (Task 2: W5, W8)
# --------------------------------------------------------------------------

def test_T04_user_cannot_view_another_users_ticket(login):
    """T04: alice cannot open bob's ticket (3); bob cannot open alice's (1)."""
    alice, bob = login("alice"), login("bob")
    assert alice.get("/tickets/1").status_code == 200  # own ticket still works
    assert alice.get("/tickets/3").status_code == 404
    assert bob.get("/tickets/1").status_code == 404
    # Not-yours looks identical to does-not-exist, so IDs cannot be enumerated.
    assert alice.get("/tickets/3").data == alice.get("/tickets/99").data


def test_T05_support_can_view_all_tickets(login):
    """T05: support staff keep access to tickets across users."""
    support = login("support")
    for ticket_id in (1, 2, 3):
        assert support.get(f"/tickets/{ticket_id}").status_code == 200
    listing = support.get("/tickets").data
    assert b"Laptop will not start" in listing and b"Printer issue" in listing


def test_T06_user_cannot_use_support_only_action(login, client, db):
    """T06: a hand-built status POST from an ordinary user is refused."""
    alice = login("alice")
    r = alice.post("/tickets/3/status", data={"status": "Closed"})
    assert r.status_code == 403
    assert ticket_status(db, 3) == "Open"
    # Not logged in at all: sent to the login page, nothing changed.
    assert client.post("/tickets/3/status", data={"status": "Closed"}).status_code == 302
    assert ticket_status(db, 3) == "Open"


def test_T06b_user_ticket_list_only_shows_own_tickets(login):
    """W5: the list view only shows the user's own tickets."""
    listing = login("alice").get("/tickets").data
    assert b"Laptop will not start" in listing
    assert b"Printer issue" not in listing  # bob's


# --------------------------------------------------------------------------
# SQL injection (Task 3: W1, W4)
# --------------------------------------------------------------------------

def test_T07_search_or_1_equals_1_cannot_bypass_owner_filter(login):
    """T07: OR 1=1 in the search does not reveal other users' tickets."""
    r = login("alice").get("/tickets", query_string={"search": "%' OR 1=1--"})
    assert r.status_code == 200
    assert b"Printer issue" not in r.data
    assert b"No matching requests found" in r.data


def test_T08_search_union_cannot_read_users_table(login):
    """T08: a UNION payload cannot pull rows from the users table."""
    for who in ("alice", "support"):
        r = login(who).get("/tickets", query_string={"search": UNION_PAYLOAD})
        assert r.status_code == 200, who
        assert b"scrypt:" not in r.data, who
        assert b"No matching requests found" in r.data, who


def test_T08b_quote_in_search_does_not_cause_error_and_search_still_works(login):
    """W4: a lone quote no longer breaks the SQL (500); normal searches work."""
    alice, support = login("alice"), login("support")
    assert alice.get("/tickets", query_string={"search": "'"}).status_code == 200
    assert support.get("/tickets", query_string={"search": "'"}).status_code == 200
    assert b"VPN access" in alice.get("/tickets", query_string={"search": "VPN"}).data
    assert b"Printer issue" in support.get("/tickets", query_string={"search": "Printer"}).data


def test_T08c_no_sql_is_built_from_strings():
    """W1/W4: static check - every .execute() uses a constant SQL string.

    Fails if any execute()/executemany()/executescript() call is given an
    f-string, + concatenation, % formatting or .format() as its SQL - either
    directly or through a variable assigned in the same function
    (e.g. sql = f"..."; conn.execute(sql)).
    """
    def is_built_from_strings(node):
        if isinstance(node, (ast.JoinedStr, ast.BinOp)):
            return True
        if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "format":
            return True
        return False

    tree = ast.parse((ROOT / "app.py").read_text())
    checked = 0
    for func in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
        assigned = {}
        for node in ast.walk(func):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        assigned.setdefault(target.id, []).append(node.value)
        for call in ast.walk(func):
            if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                    and call.func.attr in {"execute", "executemany", "executescript"}):
                continue
            checked += 1
            sql = call.args[0]
            sources = assigned.get(sql.id, []) if isinstance(sql, ast.Name) else [sql]
            for source in sources:
                assert not is_built_from_strings(source), (
                    f"SQL built from a string for execute() at app.py line {call.lineno}"
                )
    assert checked, "no execute() calls found - check the test"


# --------------------------------------------------------------------------
# Input validation and safe data handling (Task 4: W6, W7)
# --------------------------------------------------------------------------

def test_T09_missing_fields_rejected(login, db):
    """T09: missing title or description is rejected server-side (browser bypassed)."""
    alice = login("alice")
    before = ticket_count(db)
    r = alice.post("/tickets/new", data={"description": "no title sent"})
    assert r.status_code == 400 and b"Title is required." in r.data
    r = alice.post("/tickets/new", data={"title": "no description sent"})
    assert r.status_code == 400 and b"Description is required." in r.data
    assert ticket_count(db) == before


def test_T10_whitespace_only_fields_rejected(login, db):
    """T10: spaces/newlines only count as empty."""
    before = ticket_count(db)
    r = login("alice").post("/tickets/new", data={"title": "   ", "description": " \n\t "})
    assert r.status_code == 400
    assert b"Title is required." in r.data and b"Description is required." in r.data
    assert ticket_count(db) == before


def test_T11_over_length_fields_rejected_and_limits_allowed(login, db):
    """T11: over-length input rejected; exactly-at-limit input accepted."""
    alice = login("alice")
    before = ticket_count(db)
    r = alice.post("/tickets/new", data={"title": "A" * 121, "description": "ok"})
    assert r.status_code == 400 and b"120 characters or fewer" in r.data
    r = alice.post("/tickets/new", data={"title": "ok", "description": "B" * 2001})
    assert r.status_code == 400 and b"2000 characters or fewer" in r.data
    assert ticket_count(db) == before
    r = alice.post("/tickets/new", data={"title": "A" * 120, "description": "B" * 2000})
    assert r.status_code == 302
    assert ticket_count(db) == before + 1


def test_T11b_valid_ticket_saved_and_html_is_escaped(login, db):
    """W7: valid input is saved (trimmed); HTML in it is displayed, not executed."""
    alice = login("alice")
    r = alice.post("/tickets/new", data={"title": "  <script>alert(1)</script>  ", "description": "xss test"})
    assert r.status_code == 302
    new_id = db("SELECT MAX(id) AS id FROM tickets")[0]["id"]
    assert db("SELECT title FROM tickets WHERE id = ?", (new_id,))[0]["title"] == "<script>alert(1)</script>"
    page = alice.get(f"/tickets/{new_id}").data
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert b"<script>alert(1)</script>" not in page


def test_T12_status_must_be_in_allow_list(login, db):
    """T12: only Open / In Progress / Closed are accepted; DB unchanged otherwise."""
    support = login("support")
    for bad in ["Hacked", "", "closed", "Closed ", "Open'; DROP TABLE tickets;--"]:
        r = support.post("/tickets/1/status", data={"status": bad})
        assert r.status_code == 400, repr(bad)
        assert ticket_status(db, 1) == "Open", repr(bad)
    assert support.post("/tickets/1/status", data={"status": "Closed"}).status_code == 302
    assert ticket_status(db, 1) == "Closed"


def test_T12b_status_update_on_missing_ticket_is_404(login):
    """W6: updating a ticket that does not exist returns 404, not a false success."""
    assert login("support").post("/tickets/99/status", data={"status": "Open"}).status_code == 404


# --------------------------------------------------------------------------
# Session security and configuration (Task 5: W9, W10)
# --------------------------------------------------------------------------

def test_T13_session_cookie_flags(client, monkeypatch):
    """T13: HttpOnly + SameSite=Lax + expiry; Secure only when enabled for HTTPS."""
    r = client.post("/login", data={"username": "alice", "password": "AliceDemo123!"})
    cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie
    assert "Expires=" in cookie
    assert "Secure" not in cookie  # local HTTP teaching setup
    monkeypatch.setitem(portal.app.config, "SESSION_COOKIE_SECURE", True)
    r = portal.app.test_client().post("/login", data={"username": "alice", "password": "AliceDemo123!"})
    assert "Secure" in r.headers["Set-Cookie"]


def _start_app(secret):
    env = {k: v for k, v in os.environ.items() if k != "FLASK_SECRET_KEY"}
    if secret is not None:
        env["FLASK_SECRET_KEY"] = secret
    return subprocess.run(
        [sys.executable, "-c", "import app"], cwd=ROOT, env=env,
        capture_output=True, text=True, timeout=60,
    )


def test_T14_app_refuses_to_start_without_a_strong_secret():
    """T14: missing, short or the old leaked key -> the app will not start."""
    for secret in [None, "short", OLD_LEAKED_KEY]:
        result = _start_app(secret)
        assert result.returncode != 0, secret
        assert "FLASK_SECRET_KEY must be set" in result.stderr, secret


def test_T14b_cookie_forged_with_old_key_is_rejected(client):
    """W9: a 'support' cookie signed with the old leaked key no longer works."""
    client.set_cookie("session", forge_cookie(OLD_LEAKED_KEY, {"user_id": 3, "username": "support", "role": "support"}))
    r = client.get("/tickets")
    assert r.status_code == 302 and r.headers["Location"] == "/login"


def test_T14c_secret_not_hard_coded_in_repository():
    """W9: old key not in compose.yaml; .env is git-ignored and docker-ignored."""
    assert OLD_LEAKED_KEY not in (ROOT / "compose.yaml").read_text()
    assert "${FLASK_SECRET_KEY:?" in (ROOT / "compose.yaml").read_text()
    assert ".env" in (ROOT / ".gitignore").read_text().split()
    assert ".env" in (ROOT / ".dockerignore").read_text().split()


# --------------------------------------------------------------------------
# Additional controls (W12, W13, W15)
# --------------------------------------------------------------------------

def test_T15_client_locked_out_after_five_failures(client):
    """T15: 5 failures from one IP (any usernames) -> 429, even with the right password."""
    attacker = {"REMOTE_ADDR": "10.0.0.1"}
    for username in ["alice", "bob", "support", "admin", "ghost"]:
        r = client.post("/login", data={"username": username, "password": "x"}, environ_base=attacker)
        assert r.status_code == 200
    r = client.post("/login", data={"username": "bob", "password": "BobDemo123!"}, environ_base=attacker)
    assert r.status_code == 429 and b"Too many failed login attempts" in r.data
    # A different client is not affected.
    other = portal.app.test_client()
    r = other.post("/login", data={"username": "alice", "password": "AliceDemo123!"}, environ_base={"REMOTE_ADDR": "10.0.0.2"})
    assert r.status_code == 302


def test_T15b_successful_login_resets_failure_count(client):
    """W12: failures are forgiven after a successful login."""
    for _ in range(4):
        client.post("/login", data={"username": "alice", "password": "x"})
    assert client.post("/login", data={"username": "alice", "password": "AliceDemo123!"}).status_code == 302
    client.post("/logout")
    for _ in range(4):
        assert client.post("/login", data={"username": "alice", "password": "x"}).status_code == 200


def test_T16_security_events_logged_without_passwords(client, login, security_logs):
    """T16: failed logins, access denials and invalid input are logged; passwords never are."""
    client.post("/login", data={"username": "alice", "password": "TypoSecret99!"})
    alice = login("alice")
    alice.get("/tickets/3")
    alice.post("/tickets/3/status", data={"status": "Closed"})
    login("support").post("/tickets/1/status", data={"status": "Hacked"})
    text = security_logs.text
    assert "LOGIN_FAILED" in text and "username='alice'" in text
    assert "LOGIN_SUCCESS" in text
    assert "ACCESS_DENIED" in text and "reason='not_owner'" in text and "reason='support_only'" in text
    assert "INVALID_INPUT" in text and "value='Hacked'" in text
    assert "TypoSecret99!" not in text
    assert "AliceDemo123!" not in text


def test_T17_log_injection_prevented(client, security_logs):
    """T17: a newline in the username cannot forge a second log line."""
    evil = "evil\nSECURITY LOGIN_SUCCESS user='admin'"
    client.post("/login", data={"username": evil, "password": "x"})
    messages = [rec.getMessage() for rec in security_logs.records]
    failed = [m for m in messages if m.startswith("LOGIN_FAILED")]
    assert len(failed) == 1
    assert "\n" not in failed[0] and "\\n" in failed[0]
    assert not any(m.startswith("LOGIN_SUCCESS") for m in messages)


def test_T18_role_change_and_deleted_user_take_effect_immediately(login, db):
    """T18: authorisation uses the CURRENT role in the database, not the cookie's copy."""
    support = login("support")
    db("UPDATE users SET role = 'user' WHERE username = 'support'", commit=True)
    assert support.post("/tickets/1/status", data={"status": "Closed"}).status_code == 403
    assert support.get("/tickets/3").status_code == 404
    bob = login("bob")
    db("DELETE FROM users WHERE username = 'bob'", commit=True)
    r = bob.get("/tickets")
    assert r.status_code == 302 and r.headers["Location"] == "/login"


def test_T18b_idle_session_expires(login, monkeypatch):
    """W15: lifetime is short (<= 30 min, Flask's default is 31 days), and a
    session unused for longer than the lifetime is rejected by the server."""
    assert portal.app.permanent_session_lifetime <= timedelta(minutes=30)
    monkeypatch.setitem(portal.app.config, "PERMANENT_SESSION_LIFETIME", timedelta(seconds=1))
    alice = login("alice")
    time.sleep(2.1)
    r = alice.get("/tickets")
    assert r.status_code == 302 and r.headers["Location"] == "/login"


def test_T19_RESIDUAL_copied_cookie_still_valid_after_logout(login):
    """T19 - DOCUMENTS A KNOWN LIMITATION (W15), not a control.

    Logout clears the browser's cookie but the server keeps no session list, so
    a copy taken before logout still works until it expires. This test passes
    while the limitation exists; if server-side sessions are added, invert it.
    """
    alice = login("alice")
    stolen = alice.get_cookie("session").value
    alice.post("/logout")
    attacker = portal.app.test_client()
    attacker.set_cookie("session", stolen)
    assert attacker.get("/tickets").status_code == 200
