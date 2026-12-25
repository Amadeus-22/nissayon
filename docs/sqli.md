# SQL Injection — auth bypass, error-based, blind time-based

> **OWASP A03 (Injection).** Decades old and still found in real programs. The
> `sqli` attack in nissayon carries three techniques under one defense, from the
> loudest (error) to the one that always works (blind time-based).

## What it is, in one sentence

User input reaches the SQL query as **code instead of data**, so the attacker
rewrites the query — bypassing a login, reading the DB, or forcing a delay that
proves the injection even when nothing is shown.

```
SELECT * FROM users WHERE name='$u' AND pass='$p'
            $u = ' OR 1=1--            → WHERE name='' OR 1=1--'      (always true)
            $q = '                     → broken query → DB error leaks
            $q = 1' AND SLEEP(5)-- -   → response takes +5s          (blind proof)
```

## Why it happens

The query is built by **string concatenation**. The fix has been known forever —
parameterized queries / bound parameters — but ORMs get bypassed for "just this
one" raw query, and that one is the hole.

## The three techniques (and why that order)

1. **Auth bypass** — a payload in the login form that makes the WHERE clause
   always-true. Loud and obvious; `looks_authenticated` detects a 200 with a token
   or session where a 401 was expected.
2. **Error-based** — send a lone quote `'`. If a **database error** reaches the
   response (`SQL syntax`, `SQLITE_ERROR`, `ORA-…`), the quote broke the query →
   injectable. `looks_like_sql_error` matches those signatures.
3. **Blind time-based** — when there's no visible output and no error. Inject a
   payload that makes the DB **sleep** (`SLEEP(5)`, `pg_sleep(5)`,
   `WAITFOR DELAY`). If the response takes the extra seconds versus a control, the
   injection ran. This is the backbone of real-world SQLi because it works even
   when the app shows nothing. `is_time_based` compares the two timings.

## False-positive traps (why the detectors are careful)

- **Error-based**: only *database* error strings count — not a generic 500.
- **Time-based** is the subtle one. A slow app or network jitter must not look
  like a sleep. `is_time_based` requires the injected request to **both** clear the
  sleep time **and** exceed the control by ≥80% of it — so a control that was
  already slow, or a 0.3s jitter, never triggers. In practice: run it on a quiet
  network, and confirm a hit by repeating with a different sleep value (2s then 8s
  should track) before you believe it.

## How to fix it (the defense nissayon reports)

> Use parameterized queries / an ORM with bound parameters; never build SQL by
> string concatenation. Validate and reject auth input that changes the query
> shape.

## Practice it (authorized lab)

```bash
export NISSAYON_TARGET=http://localhost:3000
# auth-bypass technique (login form):
export NISSAYON_LOGIN_PATH='/rest/user/login'
# error/time-based technique (an injectable search/listing param):
export NISSAYON_SQLI_PATH='/rest/products/search'
export NISSAYON_SQLI_PARAM='q'
export NISSAYON_SQLI_SLEEP='5'
python -m nissayon --target "$NISSAYON_TARGET" -f text
# or: pytest -k sqli
```

**Rules of engagement:** only your own apps, deliberately-vulnerable labs, or a
target whose policy authorizes it and lists it in scope. Time-based payloads make
the DB sleep — keep the sleep short, don't loop it, and never run data-extraction
(UNION/dump) against a target you don't own.
