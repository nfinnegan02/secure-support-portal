# IT Support Portal — Student Starter

**Teaching application only.** This starter deliberately contains security weaknesses for a controlled assessment. Run it only on your own computer, use synthetic data, and never expose it to a public or shared network. Do not deploy the starter as a real service.

## Requirements

- Docker Engine with the Compose plugin, or Docker Desktop
- A web browser
- Git (for the recommended workflow)

## Start the application

**First-time setup (secret key):** the application no longer contains a hard-coded secret key. Create a `.env` file containing a randomly generated key before starting it:

```bash
python3 -c "import secrets; print('FLASK_SECRET_KEY=' + secrets.token_hex(32))" > .env
```

`.env` is git-ignored and must never be committed. If it is missing, `docker compose up` stops with an error.

From the project directory:

```bash
docker compose up --build
```

Open <http://127.0.0.1:5000> in your browser. The Compose file binds the service to loopback only.

To stop the application:

```bash
docker compose down
```

To stop it and delete the local teaching database so it is recreated on the next start:

```bash
docker compose down -v
docker compose up --build
```

**Warning:** `docker compose down -v` deletes the named database volume for this project. Do not use it if you want to keep your test data.

## Synthetic demo accounts

| Username | Password | Role |
|---|---|---|
| `alice` | `AliceDemo123!` | Ordinary user |
| `bob` | `BobDemo123!` | Ordinary user |
| `support` | `SupportDemo123!` | Support staff |

These credentials are intentionally simple synthetic teaching credentials. Never reuse them for any other account.

## Student tasks

1. **Authentication:** replace plaintext password storage/comparison with an established password-hashing approach and appropriate password verification. Use a suitable library; do not design your own hashing algorithm.
2. **Access control:** ensure ordinary users can view and act on only their own tickets. Support staff may view and manage tickets. Enforce permissions on the server for every relevant request.
3. **SQL injection prevention:** review all SQL statements that use user-controlled input and use parameterised queries. Explain why string-concatenated SQL is unsafe.
4. **Input validation:** validate ticket titles, descriptions and status values on the server. Define required fields, sensible length limits and allowed status values. Consider how untrusted text is displayed.
5. **Security testing:** execute the prescribed tests supplied by your lecturer. Record the objective, steps, expected result, actual result and conclusion.
6. **Security review:** explain the controls you implemented, remaining limitations and relevant session/configuration hardening.

## Automated security tests

The security tests in `tests/test_security.py` (IDs match `tests/TEST_PLAN_TEMPLATE.md`) run against a temporary database, so they never touch the Docker data. Run them on the host from the project directory:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/pytest
```

`pytest` is a development-only dependency and is not installed in the Docker image.

## Git workflow (suggested)

```bash
git status
git add .
git commit -m "Describe the change"
```

Commit regularly. Do not commit real credentials, secrets, real personal data or database files. The included `.gitignore` excludes local database files and common environment files.

## Important limitations

This is an educational starter, not a production-ready application. It intentionally lacks several security controls, including secure password handling, complete object-level authorisation, safe handling of all user-controlled SQL and robust server-side validation. Other hardening work may also be necessary. The fact that a page works does not establish that it is secure.
