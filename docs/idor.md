# IDOR / BOLA — Insecure Direct Object Reference

> Broken Object Level Authorization. **OWASP API Security #1** and one of the most
> common sources of real vulnerability-disclosure findings. This is a logic bug:
> no scanner "finds" it for you — you find it by understanding the app, and the
> `idor` attack in nissayon encodes and repeats the check once you do.

## What it is, in one sentence

The server decides what to return from the **object id in the request** instead of
checking that the **authenticated caller** is allowed to see that object.

```
GET /api/Basket/1   Authorization: Bearer <alice>   → 200  (Alice's basket — fine)
GET /api/Basket/2   Authorization: Bearer <alice>   → 200  (Bob's basket — IDOR)
```

Alice is authenticated (authe**ntication** works), but the server never checks
authori**zation** at the object level. Changing `1` to `2` reads Bob's data.

## Why it happens

The code does `SELECT * FROM baskets WHERE id = :id` and trusts the id. The
missing line is the ownership check: `AND owner_id = :current_user`. It shows up
most where ids are sequential (`/users/41`, `/orders/1002`), in REST/GraphQL
APIs, and in "export/download/invoice" endpoints that were added quickly.

Authentication ≠ authorization. Being logged in is not permission to see *this*
object. "The id is a random UUID so nobody will guess it" is **not** access
control — ids leak (referrers, logs, emails, other API responses).

## How to find it (the method the attack automates)

The classic, low-false-positive procedure uses more than one identity:

1. **Create two accounts** you control — attacker (Alice) and victim (Bob) — or
   use two the program gives you. Never use a stranger's account.
2. As **Bob**, note an object id that is his and a value that is *his only* (his
   email, an order total) — the **marker**.
3. As **Alice**, request Alice's own object → expect **200** (baseline: the
   session works and the path is right).
4. As **Alice**, request **Bob's** object by id.
   - Proper authz → **401/403**, or **404** (not even confirming it exists).
   - IDOR → **200** returning Bob's data (the marker appears in Alice's response).
5. (Deeper) also request a **nonexistent** id to learn what "absent" looks like,
   so you don't mistake a generic 200 page for real data.

Also try: HTTP method swaps (`GET` allowed but `PUT`/`DELETE` on another id?),
the id in a different place (body, header, JWT claim), and mass-assignment of an
`ownerId` field.

## False-positive traps (why the detector is careful)

`nissayon/attacks/idor.py::is_vulnerable` refuses to cry wolf:

- **Broken baseline** — if *your own* object returns 401, your session/path is
  wrong; the test proves nothing. → inconclusive, not a finding.
- **Shared/public resource** — a 200 that is the same for everyone is not a
  cross-user read. The **marker** is what proves the data is the victim's.
- **200-for-anything endpoints** — some return 200 + a body for any id. Without a
  marker that is only *suspicious*: reported **medium / CONFIRM MANUALLY**, never
  as a confirmed high.
- A confirmed read (marker present) is **high**; the unconfirmed 200 is **medium**.

## How to fix it (the defense nissayon reports)

> Enforce object-level authorization on **every** request: check that the
> authenticated user owns or may access the referenced id. Do not rely on
> unguessable ids.

Concretely: scope every query by the current principal
(`WHERE id = :id AND owner_id = :me`), centralize the check so no new endpoint
can forget it, and prefer returning 404 over 403 for objects the caller may not
see (don't confirm existence).

## Practice it (authorized lab)

OWASP **Juice Shop** (`http://localhost:3000`), the "View Basket of another user"
challenge:

```bash
# register two users in the UI, then:
export NISSAYON_TARGET=http://localhost:3000
export NISSAYON_IDOR_RESOURCE='/api/Basket/{id}'
export NISSAYON_IDOR_USER='alice@juice.sh'      # attacker you control
export NISSAYON_IDOR_PASS='...'
export NISSAYON_IDOR_OWN_ID='1'                 # Alice's basket id
export NISSAYON_IDOR_VICTIM_ID='2'              # Bob's basket id
export NISSAYON_IDOR_VICTIM_MARKER='bob@juice.sh'
python -m nissayon --target "$NISSAYON_TARGET" -f text
# or: pytest -k idor   (a failing test == a live IDOR, message == the fix)
```

**Rules of engagement:** only your own apps or deliberately-vulnerable labs, or a
target whose VDP/bug-bounty policy authorizes it and lists it in scope. Use only
accounts you own. Stop at proof — read one object, document it, report it; never
enumerate other users' data.
