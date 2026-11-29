"""Teaching starter: deliberately incomplete IT support portal.

IMPORTANT: This application contains intentional security weaknesses for a
controlled teaching exercise. Run only on localhost with synthetic data.
Never deploy it to a public or shared network in this form.
"""

import logging
import os
import sqlite3
import threading
import time
from datetime import timedelta
from functools import wraps
from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

APP_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.environ.get("PORTAL_DB_PATH", os.path.join(APP_DIR, "data", "portal.db"))

# W6 fix: the only status values the server will accept (allow-list). Also used
# to build the drop-down in ticket_detail.html so the two cannot drift apart.
ALLOWED_STATUSES = ("Open", "In Progress", "Closed")

# W7 fix: maximum lengths for ticket fields, enforced on the server and mirrored
# in the form's maxlength attributes (which are for usability only).
TITLE_MAX = 120
DESC_MAX = 2000


# W12 fix: lock a client (IP address) out for LOCKOUT_SECONDS after
# MAX_FAILED_LOGINS failed logins, whichever usernames were tried.
# Kept in memory: resets when the app restarts (see residual risks).
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 300
_failed_logins = {}  # client IP -> (failed_count, locked_until_timestamp)
_failed_lock = threading.Lock()  # the dev server handles requests in threads


def is_locked_out(client):
    with _failed_lock:
        _, locked_until = _failed_logins.get(client, (0, 0))
        return locked_until > time.time()


def record_failed_login(client):
    """Count a failure; return True if this failure triggered a lockout."""
    with _failed_lock:
        count, locked_until = _failed_logins.get(client, (0, 0))
        count += 1
        if count >= MAX_FAILED_LOGINS:
            _failed_logins[client] = (0, time.time() + LOCKOUT_SECONDS)
            return True
        _failed_logins[client] = (count, locked_until)
        return False


def clear_failed_logins(client):
    with _failed_lock:
        _failed_logins.pop(client, None)


# W13 fix: security event logging. One line per event to stdout, readable with
# `docker compose logs portal | grep SECURITY`. Passwords are NEVER logged.
security_log = logging.getLogger("security")
_log_handler = logging.StreamHandler()
_log_handler.setFormatter(logging.Formatter("%(asctime)s SECURITY %(message)s"))
security_log.addHandler(_log_handler)
security_log.setLevel(logging.INFO)
security_log.propagate = False


def log_security(event, **details):
    """Log a security event with the client IP and logged-in user.

    Every value goes through repr(), which quotes it and escapes newlines and
    other control characters, so user input such as a username containing
    "\\n" cannot forge an extra log line (log injection, CWE-117). Values are
    also truncated so a huge input cannot flood the log.
    """
    fields = {"ip": request.remote_addr, "user": session.get("username"), **details}
    parts = " ".join(f"{key}={repr(value)[:120]}" for key, value in fields.items())
    security_log.info(f"{event} {parts}")

app = Flask(__name__)

# W9 fix: the secret key signs the session cookie, so it must come from
# configuration (the git-ignored .env file via compose.yaml), never from code.
# There is deliberately no default: the app refuses to start without a strong key.
_LEAKED_KEYS = {"local-teaching-secret-change-me"}  # in git history - treat as public
_secret = os.environ.get("FLASK_SECRET_KEY", "")
if len(_secret) < 32 or _secret in _LEAKED_KEYS:
    raise RuntimeError(
        "FLASK_SECRET_KEY must be set to a random value of at least 32 characters. "
        "Generate one with: python3 -c \"import secrets; print(secrets.token_hex(32))\""
    )
app.secret_key = _secret

# W10 fix: explicit session cookie flags.
#  - HttpOnly: JavaScript cannot read the cookie (limits session theft via XSS).
#  - SameSite=Lax: cookie not sent on cross-site POSTs (partial CSRF defence),
#    but still sent when a user follows a normal link to the portal.
#  - Secure: only send over HTTPS. Off by default because the teaching setup is
#    plain HTTP on 127.0.0.1; set SESSION_COOKIE_SECURE=true for HTTPS deployment.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true",
    # W15 fix: session timeout. Flask stores the issue time inside the signed
    # cookie and rejects it server-side once it is older than this, so editing
    # the browser's expiry does not help. Refreshed on each request, so it acts
    # as an idle timeout.
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=int(os.environ.get("SESSION_LIFETIME_MINUTES", "30"))),
)


def get_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('user', 'support'))
            );
            CREATE TABLE IF NOT EXISTS tickets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Open',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(owner_id) REFERENCES users(id)
            );
            """
        )
        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            # W2 fix: store a salted scrypt hash (Werkzeug's default), never the
            # plaintext password. The password column now holds the hash string,
            # e.g. "scrypt:32768:8:1$<salt>$<hash>".
            conn.executemany(
                "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                [
                    ("alice", generate_password_hash("AliceDemo123!"), "user"),
                    ("bob", generate_password_hash("BobDemo123!"), "user"),
                    ("support", generate_password_hash("SupportDemo123!"), "support"),
                ],
            )
            conn.executemany(
                "INSERT INTO tickets (owner_id, title, description, status) VALUES (?, ?, ?, ?)",
                [
                    (1, "Laptop will not start", "The laptop does not power on.", "Open"),
                    (1, "VPN access", "I cannot connect to the staff VPN.", "In Progress"),
                    (2, "Printer issue", "The printer on the first floor is jammed.", "Open"),
                ],
            )


def refresh_session_from_db():
    """W15 fix: re-check the logged-in user against the database.

    The cookie only says who the user WAS at login. Look them up again on every
    request: a deleted user's session ends, and the role used for every
    authorisation decision is the CURRENT one from the database, not the copy in
    the cookie. Returns False if the session is no longer valid.
    """
    if "user_id" not in session:
        return False
    with get_db() as conn:
        user = conn.execute(
            "SELECT username, role FROM users WHERE id = ?", (session["user_id"],)
        ).fetchone()
    if user is None:
        log_security("SESSION_ENDED", reason="user_no_longer_exists")
        session.clear()
        return False
    if user["role"] != session.get("role"):
        log_security("ROLE_REFRESHED", old_role=session.get("role"), new_role=user["role"])
    session["username"] = user["username"]
    session["role"] = user["role"]
    return True


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not refresh_session_from_db():
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def support_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not refresh_session_from_db():
            return redirect(url_for("login"))
        if session.get("role") != "support":
            log_security("ACCESS_DENIED", reason="support_only", path=request.path)
            abort(403)
        return view(*args, **kwargs)
    return wrapped


@app.route("/")
def index():
    if session.get("user_id"):
        return redirect(url_for("tickets"))
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        # W12 fix: failures are counted per client IP address, so the client is
        # locked out whichever usernames it tries. Checked BEFORE the password,
        # so a correct guess during the lockout does not get in either.
        attempt_key = request.remote_addr
        if is_locked_out(attempt_key):
            log_security("LOGIN_LOCKOUT", reason="attempt_while_locked", username=username)
            flash("Too many failed login attempts. Try again in a few minutes.", "error")
            return render_template("login.html"), 429

        # W1 fix: parameterised query. The ? placeholder sends the username to
        # SQLite separately from the SQL text, so input such as alice'-- is
        # treated as a literal username and cannot change the query structure.
        query = (
            "SELECT id, username, password, role FROM users WHERE username = ?"
        )

        with get_db() as conn:
            user = conn.execute(query, (username,)).fetchone()
        # W3 fix: verify against the stored hash. check_password_hash reads the
        # algorithm, cost and salt from the stored string, hashes the submitted
        # password the same way and compares in constant time.
        if user and check_password_hash(user["password"], password):
            clear_failed_logins(attempt_key)
            session.clear()
            session.permanent = True  # W15: apply PERMANENT_SESSION_LIFETIME
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            log_security("LOGIN_SUCCESS")
            return redirect(url_for("tickets"))
        log_security("LOGIN_FAILED", username=username)
        if record_failed_login(attempt_key):
            log_security("LOGIN_LOCKOUT", reason="threshold_reached",
                         failures=MAX_FAILED_LOGINS, lock_seconds=LOCKOUT_SECONDS)
        flash("Login failed. Check your username and password.", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))


@app.route("/tickets")
@login_required
def tickets():
    search = request.args.get("search", "").strip()
    with get_db() as conn:
        if session.get("role") == "support":
            if search:
                # W4 fix: parameterised query. The % wildcards are added to the
                # bound VALUE, not the SQL text, so a ' in the search is just a
                # character and cannot close the string or add SQL.
                rows = conn.execute(
                    "SELECT tickets.*, users.username AS owner_name FROM tickets "
                    "JOIN users ON tickets.owner_id = users.id "
                    "WHERE tickets.title LIKE ? ORDER BY tickets.id DESC",
                    (f"%{search}%",),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT tickets.*, users.username AS owner_name FROM tickets "
                    "JOIN users ON tickets.owner_id = users.id ORDER BY tickets.id DESC"
                ).fetchall()
        else:
            if search:
                # W4 fix: both the owner_id and the search value are bound as
                # parameters, so the ownership filter cannot be bypassed.
                rows = conn.execute(
                    "SELECT tickets.*, users.username AS owner_name FROM tickets "
                    "JOIN users ON tickets.owner_id = users.id "
                    "WHERE tickets.owner_id = ? AND tickets.title LIKE ? "
                    "ORDER BY tickets.id DESC",
                    (session["user_id"], f"%{search}%"),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT tickets.*, users.username AS owner_name FROM tickets "
                    "JOIN users ON tickets.owner_id = users.id WHERE tickets.owner_id = ? "
                    "ORDER BY tickets.id DESC",
                    (session["user_id"],),
                ).fetchall()
    return render_template("tickets.html", tickets=rows, search=search)


@app.route("/tickets/new", methods=["GET", "POST"])
@login_required
def new_ticket():
    if request.method == "POST":
        # W7 fix: server-side validation. strip() makes whitespace-only input
        # count as empty; \r\n is normalised so a line break counts as one
        # character, matching how the browser's maxlength counts it.
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").replace("\r\n", "\n").strip()

        errors = []
        if not title:
            errors.append("Title is required.")
        elif len(title) > TITLE_MAX:
            errors.append(f"Title must be {TITLE_MAX} characters or fewer.")
        if not description:
            errors.append("Description is required.")
        elif len(description) > DESC_MAX:
            errors.append(f"Description must be {DESC_MAX} characters or fewer.")

        if errors:
            log_security("INVALID_INPUT", form="new_ticket", errors=errors)
            # Nothing is saved; show the form again with the errors and the
            # user's input, and a 400 status.
            return render_template(
                "new_ticket.html", errors=errors, title=title, description=description,
                title_max=TITLE_MAX, desc_max=DESC_MAX,
            ), 400

        with get_db() as conn:
            conn.execute(
                "INSERT INTO tickets (owner_id, title, description) VALUES (?, ?, ?)",
                (session["user_id"], title, description),
            )
        flash("Support request submitted.", "success")
        return redirect(url_for("tickets"))
    return render_template("new_ticket.html", title_max=TITLE_MAX, desc_max=DESC_MAX)


@app.route("/tickets/<int:ticket_id>")
@login_required
def ticket_detail(ticket_id):
    with get_db() as conn:
        ticket = conn.execute(
            "SELECT tickets.*, users.username AS owner_name FROM tickets "
            "JOIN users ON tickets.owner_id = users.id WHERE tickets.id = ?",
            (ticket_id,),
        ).fetchone()
    if ticket is None:
        abort(404)
    # W5 fix: object-level authorisation. Ordinary users may only view their
    # own tickets; support may view all. 404 (not 403) so other users' ticket
    # IDs cannot be discovered by enumeration.
    if session.get("role") != "support" and ticket["owner_id"] != session["user_id"]:
        log_security("ACCESS_DENIED", reason="not_owner", ticket=ticket_id)
        abort(404)
    return render_template("ticket_detail.html", ticket=ticket, statuses=ALLOWED_STATUSES)


@app.route("/tickets/<int:ticket_id>/status", methods=["POST"])
@support_required
def update_ticket_status(ticket_id):
    status = request.form.get("status", "")
    # W6 fix: reject anything that is not exactly one of the allowed values,
    # before the database is touched.
    if status not in ALLOWED_STATUSES:
        log_security("INVALID_INPUT", field="status", value=status, ticket=ticket_id)
        abort(400)
    with get_db() as conn:
        # Return 404 for a ticket that does not exist instead of a false
        # "updated" message.
        exists = conn.execute("SELECT 1 FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
        if exists is None:
            abort(404)
        conn.execute("UPDATE tickets SET status = ? WHERE id = ?", (status, ticket_id))
    log_security("STATUS_CHANGED", ticket=ticket_id, status=status)
    flash("Ticket status updated.", "success")
    return redirect(url_for("ticket_detail", ticket_id=ticket_id))


with app.app_context():
    init_db()


if __name__ == "__main__":
    # Local-only development server. Docker Compose binds the port to 127.0.0.1.
    app.run(host="0.0.0.0", port=5000, debug=False)
