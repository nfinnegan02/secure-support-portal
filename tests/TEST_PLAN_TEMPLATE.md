# Security test record

Test IDs match the Security Testing section of the technical report and the
automated tests in `tests/test_security.py` (`test_T01_...` etc.). The W/T
references point to the manual before/after evidence in the report's Remedies
section.

**How the tests were run**

- **Manual:** against the app running in Docker Compose (`http://127.0.0.1:5000`)
  with the synthetic demo accounts. Browser-side restrictions were bypassed by
  editing the page in DevTools (removing `required`/`maxlength`, editing
  `<option>` values) or by sending requests directly with `curl` / `fetch()`.
- **Automated:** `pytest` (see README, "Automated security tests"). Each test
  gets a fresh, seeded temporary database, so tests are independent and
  repeatable. Requests go straight to the server through Flask's test client,
  so no browser-side check is involved.

**Accounts:** `alice` (user, owns tickets 1 and 2), `bob` (user, owns ticket 3),
`support` (support staff). Passwords are the synthetic demo passwords in the README.

## Test record

| Test ID | Security requirement | Test objective | Preconditions/account | Steps/input | Expected result | Actual result | Pass/fail | Evidence reference | Explanation/conclusion |
|---|---|---|---|---|---|---|---|---|---|
| T01 | Authentication | Legitimate login still works with hashed passwords | Logged out | Log in as `alice` / correct password | 302 to `/tickets`, "Signed in as alice" | Logged in, redirected to ticket list | Pass | W1/T1, W3/T2; `test_T01_valid_login_succeeds` | `check_password_hash()` verifies the correct password against the stored scrypt hash. |
| T01b | Authentication (storage) | Passwords are not stored in plaintext | Fresh database | Query `users` table; hash the same password twice | Every value starts `scrypt:`; two hashes differ | All three start `scrypt:32768:8:1$...`; hashes differ | Pass | W2/T1, W2/T4; `test_T01b_passwords_stored_as_salted_hashes` | A database leak no longer reveals passwords; the random salt defeats precomputed tables. |
| T02 | Authentication | Invalid credentials are rejected | Logged out | `alice` / `wrong`; unknown user `nobody` | "Login failed", not logged in | Rejected, "Login failed" | Pass | W1/T2, W1/T5; `test_T02_invalid_login_rejected` | A known username with a wrong password, or an unknown username, gives no access. |
| T03 | Authentication / SQL injection | A username alone (or injected SQL) cannot log in | Logged out | Username `alice'--`, `' OR '1'='1' --`, any password | "Login failed" | Rejected (injection blocked) | Pass | W1/T3, W1/T4; `test_T03_...` | The parameterised query treats the input as a literal username, so the comment cannot remove the password check. |
| T04 | Access control | A user cannot read another user's ticket | `alice` and `bob` logged in | alice → `/tickets/3`; bob → `/tickets/1`; alice → `/tickets/99` | 404 for all three; identical pages | 404 Not Found | Pass | W5/T2–T4; `test_T04_user_cannot_view_another_users_ticket` | Ownership is enforced on the server. "Not yours" looks like "does not exist", so ticket IDs cannot be enumerated. |
| T05 | Access control | Support can still view tickets across users | `support` logged in | Open `/tickets/1`, `/2`, `/3`; view list | All 200; list shows alice's and bob's tickets | Both tickets load | Pass | W5/T5; `test_T05_support_can_view_all_tickets` | The ownership check does not break the intended support role. |
| T06 | Access control | Support-only action cannot be reached by crafting a request | `alice` logged in | `POST /tickets/3/status` `status=Closed` via `fetch()`/curl | 403; ticket still Open | 403 Forbidden | Pass | W5/T6, W8/T1; `test_T06_user_cannot_use_support_only_action` | `@support_required` enforces the role on the server; hiding the form is not the control. |
| T07 | SQL injection | Search cannot bypass the owner filter | `alice` logged in | Search `%' OR 1=1--` | 200, no tickets, bob's not shown | No tickets returned (bob's not shown) | Pass | W4/T2; `test_T07_...` | The search text is bound as a value, so it cannot change the meaning of the query. |
| T08 | SQL injection | Search cannot read the users table | `alice`, then `support` | Search `' UNION SELECT id,id,username\|\|' : '\|\|password,role,role,id,username FROM users--` | 200, "No matching requests found", no hashes | No user rows returned | Pass | W4/T3; `test_T08_search_union_cannot_read_users_table` | UNION injection is prevented in both the user and support branches. |
| T08b | SQL injection | A quote no longer breaks the query; normal search works | `alice`, `support` | Search `'`; search `VPN` / `Printer` | 200 (no 500); matching tickets returned | 200; "VPN access" / "Printer issue" found | Pass | W4/T1, W4/T4–T6; `test_T08b_...` | Legitimate searching is unaffected by the fix. |
| T08c | SQL injection (code review) | No SQL statement in app.py is built from strings | Source code | Static check of every `execute()` call, including SQL held in variables | No f-string / `+` / `%` / `.format()` SQL | All `execute()` calls use constant SQL with `?` | Pass | `test_T08c_no_sql_is_built_from_strings` | Supports the claim that **every** query was reviewed, not just the ones tested through the UI. |
| T09 | Input validation | Required fields enforced on the server | `alice` logged in | POST `/tickets/new` with no title; with no description | 400 with error; nothing saved | 400 "Title is required" | Pass | W7/T2; `test_T09_missing_fields_rejected` | Removing the browser's `required` attribute does not bypass validation. |
| T10 | Input validation | Whitespace-only input treated as empty | `alice` logged in | Title `"   "`, description of spaces/newlines | 400, both "required" errors; nothing saved | 400, both required errors | Pass | W7/T3; `test_T10_whitespace_only_fields_rejected` | Values are stripped before checking. |
| T11 | Input validation | Maximum lengths enforced on the server | `alice` logged in | Title 121 chars; description 2001 chars; then exactly 120 / 2000 | 400 for over-length; at-limit saved | 400 length errors; at-limit saved | Pass | W7/T4–T5; `test_T11_...` | `maxlength` in the browser is usability only; the server enforces the limits, including at the boundary. |
| T11b | Safe data handling | HTML in ticket text is displayed, not executed | `alice` logged in | Title `<script>alert(1)</script>` | Saved; page shows `&lt;script&gt;`; no alert | Saved, displayed as text | Pass | W7/T6; `test_T11b_...` | Jinja2 auto-escaping prevents stored XSS. |
| T12 | Input validation | Status must be on the allow-list | `support` logged in | Status `Hacked`, empty, `closed`, `Closed ` (space), SQL text; then `Closed` | 400 and unchanged for all invalid; valid accepted | 400 Bad Request; valid value accepted | Pass | W6/T1–T3; `test_T12_status_must_be_in_allow_list` | Only exact allowed values are stored, even when the form is edited in DevTools. |
| T12b | Input validation | Missing ticket handled safely | `support` logged in | Update status of `/tickets/99` | 404 | 404 Not Found | Pass | W6/T4; `test_T12b_...` | No false "updated" message for a non-existent ticket. |
| T13 | Session security | Cookie flags set correctly | Logged out | Log in; inspect `Set-Cookie`; run `document.cookie`; enable `SESSION_COOKIE_SECURE=true` | `HttpOnly; SameSite=Lax; Expires=...`; no `Secure` locally; `Secure` when enabled; `document.cookie` = `''` | HttpOnly, SameSite=Lax; `document.cookie` returned `''` | Pass | W10/T1–T2, W15/T1; `test_T13_session_cookie_flags` | Script access and cross-site sending are limited; Secure is ready for HTTPS. |
| T14 | Configuration | No hard-coded / weak secret | No `.env`; then short key; then old key | `docker compose up`; start app with `short` and with the old leaked key | Compose refuses; app refuses to start in each case | Compose error "required variable FLASK_SECRET_KEY is missing a value" | Pass | W9/T1; `test_T14_app_refuses_to_start_without_a_strong_secret` | The app fails safely instead of running with a known key. |
| T14b | Configuration | Cookie forged with the old leaked key is rejected | Logged out | Set `session` cookie signed with `local-teaching-secret-change-me` claiming `role=support` | 302 to `/login` | Redirected to `/login` | Pass | W9 (before: forged cookie); `test_T14b_...` | Session forgery with the published key no longer works. |
| T14c | Configuration | Secret not committed | Repository | Check `compose.yaml`, `.gitignore`, `.dockerignore` | Old key absent; `.env` ignored by Git and Docker | As expected | Pass | W9/T2; `test_T14c_...` | The real key is supplied by configuration and kept out of Git and the image. |
| T15 | Authentication (brute force) | Client locked out after repeated failures | Logged out, one IP | 5 failed logins with different usernames, then bob's correct password; then a second IP | 200 ×5, then 429 even with correct password; other IP unaffected | 200 ×5, then 429 | Pass | W12/T1; `test_T15_...` | Guessing is limited per client, whichever usernames are tried. |
| T15b | Authentication (usability) | Successful login resets the counter | Logged out | 4 failures, correct login, logout, 4 more failures | No lockout | Not locked out | Pass | W12/T2; `test_T15b_...` | Legitimate users who mistype are not locked out unnecessarily. |
| T16 | Logging | Security events recorded, passwords never | Accounts as needed | Failed login, IDOR attempt, support-only POST, invalid status | `LOGIN_FAILED`, `LOGIN_SUCCESS`, `ACCESS_DENIED` (not_owner, support_only), `INVALID_INPUT`; no passwords in log | All events logged; no passwords present | Pass | W13/T1–T2; `test_T16_...` | Attacks can now be detected in `docker compose logs`. |
| T17 | Logging | Log injection prevented | Logged out | Username `evil\nSECURITY LOGIN_SUCCESS user='admin'` | One `LOGIN_FAILED` line with `\n` escaped; no forged entry | Newline escaped, single line | Pass | W13/T3; `test_T17_log_injection_prevented` | Attackers cannot forge log entries (CWE-117). |
| T18 | Session / authorisation | Role and account changes take effect immediately | `support` and `bob` logged in | Downgrade support's role in DB; delete bob from DB | Support gets 403/404 straight away; bob redirected to login | 403 / 404; bob → `/login` | Pass | W15/T4; `test_T18_...` | Authorisation uses the current database role, not the copy in the cookie. |
| T18b | Session | Idle sessions expire | `alice` logged in | Configured lifetime checked; idle past lifetime | Lifetime ≤ 30 min; request after expiry → `/login` | 302 → `/login` | Pass | W15/T3; `test_T18b_idle_session_expires` | A copied or abandoned cookie stops working after the idle timeout. |
| T19 | Session (**residual risk**) | Document that logout does not revoke a copied cookie | `alice` logged in | Copy cookie, log out, reuse the copy | **Still logged in** (known limitation) | 200, still valid | N/A (documents limitation) | W15/T2; `test_T19_RESIDUAL_...` | Confirms the accepted residual risk. Fix requires server-side sessions; invert this test if added. |

## Baseline: the same automated tests against the original starter

The full suite was also run against the unmodified starter commit (`9a40a1e`)
to confirm the tests actually detect the weaknesses rather than passing
regardless.

| | Original starter | Fixed application |
|---|---|---|
| Passed | 8 | 29 |
| Failed / error | 21 | 0 |

The 8 tests that also pass on the starter are expected:

- **T01, T02, T05** check legitimate use (valid login, wrong password, support access), which worked before.
- **T06, T06b**: `@support_required` and the list-view owner filter already existed in the starter.
- **T14b** runs with a test key, so the forged cookie fails on both; the starter's *fallback* to the leaked key is caught by T14 and T14c, which fail on the starter.
- **T15b** checks that the lockout does not trigger too early; with no lockout in the starter it passes trivially.
- **T19** documents a limitation present in both versions.

## What these tests do and do not show

The tests show that each tested route rejects the specific inputs tried, and
that legitimate use still works. They do not prove the application is secure as
a whole: they cannot find vulnerabilities in routes or inputs nobody thought to
test, they run against Flask's test client rather than a deployed HTTPS
service, and they do not cover CSRF (W11, residual) or the demo credentials on
the login page (W14, accepted).
