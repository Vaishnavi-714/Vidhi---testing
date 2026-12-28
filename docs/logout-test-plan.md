# Logout test plan (VUAT-4)

## Scope
Logging out, server-side session invalidation, and access control on protected routes
(`GET /dashboard`, `GET /api/me`).

## Automated tests
Run `npm test`.

| ID | Check | Expected result | Test (`test/logout.test.js` unless noted) |
|----|-------|-----------------|------|
| TC-01 | Log in, then `POST /api/logout` | 200, cookie cleared, protected routes refused | `TC-01: ...` |
| TC-02 | Reuse the old token after logout | Removed from the store; `/dashboard` redirects to `/login`, `/api/me` returns 401 | `TC-02: ...` |
| LO-03 | Log out one of two sessions | The other session stays valid | `logout ends only the current session` |
| LO-04 | Log out without a cookie | 200, no `Set-Cookie` | `logout without a session cookie ...` |
| LO-05 | Log out twice, or with a forged token | 200 | `logging out twice ...` |
| LO-06 | `GET /api/logout` | 404, still logged in | `a GET request does not log the user out` |
| LO-07 | Missing or forged token on protected routes | Redirect or 401 | `test/login.test.js`: `protected routes reject ...` |
| LO-08 | Expired session on a protected route | 401 | `test/login.test.js`: `sessions expire` |

## Manual browser tests
These cover client-side behaviour that the automated tests do not run. Start with `npm start`,
register at `http://localhost:3000/register`, and log in.

| ID | Steps | Expected result |
|----|-------|-----------------|
| M-01 | On the dashboard, click **Log out** | The login page opens |
| M-02 | After M-01, press the browser's Back button | Dashboard details are not shown; the login page opens |
| M-03 | After M-01, enter `/dashboard` in the address bar | The login page opens |
| M-04 | Open the dashboard in two tabs, log out in one, reload the other | The login page opens |
| M-05 | Stop the server, then click **Log out** | A network error is shown; the user is not told they are logged out |

## Known limits
- A tab that is already open keeps showing its content until it is reloaded or navigated.
- Sessions are held in memory, so they are per process and are lost on restart.
