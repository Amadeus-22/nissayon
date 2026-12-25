# Broken Access Control — function/endpoint level

> **OWASP A01:2021 — the #1 web risk.** IDOR (see [idor.md](idor.md)) is its
> *object*-level cousin ("another user's id"); this file is its *function*-level
> case: reaching a route or action you should never reach at all. Both are logic
> bugs — the `access_control` attack in nissayon encodes the forced-browsing check
> once you understand it.

## What it is, in one sentence

An endpoint performs a privileged action (or returns privileged data) without
checking **on the server** that the caller is allowed to — the protection is only
that the UI doesn't show the button.

```
GET /api/Users                     (no auth)  → 200  [list of all users]   ← broken
GET /rest/admin/application-config (no auth)  → 200  [secrets, API keys]    ← broken
GET /api/Users                     (no auth)  → 401                         ← enforced
```

## Why it happens

The route is wired up and the business logic runs, but the **authorization check
is missing or only in the frontend**. Common shapes:

- **Forced browsing** — an admin/internal URL that was never meant to be linked,
  but responds to anyone who requests it directly.
- **Missing role check** — any authenticated user can call an admin-only action
  (vertical privilege escalation).
- **Client-side-only control** — the Angular/React app hides the link, but the
  API endpoint behind it has no guard.
- **Verb tampering** — `GET` is checked, `POST`/`PUT`/`DELETE` isn't.

The root cause is "allow by default": the code protects the routes it *remembered*
to protect. Secure systems **deny by default** and require an explicit grant.

## How to find it (what the attack automates)

1. Enumerate routes the app clearly treats as privileged: anything under
   `/admin`, `/api/Users`, config/debug/metrics/export endpoints, and links that
   only appear *after* you log in as an admin.
2. Request each one **with no credentials at all** (and later as a low-privilege
   user).
3. Read the status:
   - **401/403** → access control enforced (good).
   - **404** → absent or hidden (not a finding by itself).
   - **3xx to /login** → bounced to auth (good).
   - **200** → the endpoint answered an anonymous caller → **missing access
     control**. Confirm the body really is privileged data/function.
4. Repeat the ones that passed anonymously as a *logged-in non-admin* to catch
   horizontal/vertical escalation.

## False-positive traps (why the detector is narrow)

`nissayon/attacks/bac.py::is_exposed` only calls a **200 to an anonymous caller**
an exposure. It explicitly treats 401/403 (denied), 404 (hidden) and 3xx (login
redirect) as safe. You still verify the 200's *body*: a 200 that is just the SPA
shell or a public page is not a finding — the win is privileged **data or action**
reachable without authorization. Feed the attack only paths you genuinely expect
to be protected (via `NISSAYON_BAC_PATHS`), so a public endpoint never shows up as
a false positive.

## How to fix it (the defense nissayon reports)

> Enforce function/endpoint-level authorization server-side on every protected
> route: deny by default and check the caller's role/permission before acting.
> Never rely on the UI hiding a link — the endpoint must reject the request itself.

Centralize the check (middleware/guard) so a new route is protected unless it
*opts out*, log access-control failures, and test the negative case (a non-admin
getting 403) as a first-class test.

## Practice it (authorized lab)

OWASP Juice Shop — the "Access the administration section" / "View another user's
data" challenges:

```bash
export NISSAYON_TARGET=http://localhost:3000
export NISSAYON_BAC_PATHS='/api/Users,/rest/admin/application-configuration,/metrics'
python -m nissayon --target "$NISSAYON_TARGET" -f text
# or: pytest -k access_control   (a failing test == a route with no auth guard)
```

**Rules of engagement:** only your own apps, deliberately-vulnerable labs, or a
target whose VDP/bug-bounty policy authorizes it and lists it in scope. Confirm
the exposure and stop — read enough to prove it, document, report; never dump or
alter other users' data.
