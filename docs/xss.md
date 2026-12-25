# XSS — Cross-Site Scripting (reflected)

> **OWASP A03 (Injection), client side.** The server returns attacker-controlled
> markup that the victim's browser executes. The `xss` attack in nissayon catches
> the common **reflected** case; stored and DOM XSS are found by hand from here.

## What it is, in one sentence

Input is written into the HTML response **without encoding**, so `<script>` (or
`<svg onload=…>`) sent by the attacker runs in the victim's browser, in the
victim's session.

```
/search?q=hello                    → <p>You searched: hello</p>
/search?q="><svg/onload=alert(1)>  → <p>You searched: "><svg/onload=alert(1)></p>   ← executes
```

## Why it happens

The template concatenates user input into HTML instead of **context-aware output
encoding**. "Reflected" = the input in the request is echoed straight back in that
response (search terms, error messages, `?redirect=` values). "Stored" = the input
is saved and later rendered to other users (comments, profile names) — higher
impact. "DOM" = client-side JS writes the input into the page itself.

## How to find it (what the attack automates)

1. Find a parameter whose value appears in the response (search, filters, error
   text, any echoed field).
2. Send a **unique probe** with a dangerous tag and a random marker:
   `"><svg/onload=alert(1)>nxss<token>`.
3. Read the response:
   - probe comes back **verbatim** (raw `<svg …>`) → reflected XSS.
   - marker present but **entity-encoded** (`&lt;svg…`) → output encoding held.
   - marker absent → not reflected at this sink.
4. By hand: check the **context** it lands in (HTML body vs attribute vs inside a
   `<script>` vs a URL) — the break-out differs, and a payload that's inert in one
   context fires in another.

## False-positive traps (why the detector is careful)

`nissayon/attacks/xss.py::is_reflected_xss` demands the **exact probe, verbatim**,
and uses a **random marker** so it never matches unrelated page text. Entity-
encoded reflection is explicitly reported as *safe*. Note the limits: a verbatim
reflection in the raw HTML is a strong signal, but the real proof is that it
executes in that context — confirm in a browser before reporting, and remember the
detector won't see DOM-only or stored XSS.

## How to fix it (the defense nissayon reports)

> Output-encode user content for its context (HTML/attribute/JS) and set a strict
> CSP. Treat every stored value as untrusted when rendering.

Encoding is the primary fix (the right encoder for each context); a strict
Content-Security-Policy is the strong second layer that blocks injected scripts
even if one slips through.

## Practice it (authorized lab)

```bash
export NISSAYON_TARGET=http://localhost:3000
export NISSAYON_XSS_PATH='/search'      # a param echoed into the page
export NISSAYON_XSS_PARAM='q'
python -m nissayon --target "$NISSAYON_TARGET" -f text
# or: pytest -k xss
```

**Rules of engagement:** only your own apps, deliberately-vulnerable labs, or a
target whose policy authorizes it and lists it in scope. Use a harmless proof
(`alert` / a unique marker) — never a payload that steals sessions or acts on
other users.
