# Open Redirect

> Often rated low alone, but a **force multiplier**: it makes a phishing link live
> on the *trusted* domain, and it's the classic way to steal an OAuth
> `code`/token via a `redirect_uri`. The `open_redirect` attack in nissayon catches
> it, including the protocol-relative bypass.

## What it is, in one sentence

An endpoint redirects the browser to a URL taken from a parameter without checking
the destination, so a link on `trusted.com` sends the victim to the attacker's
site.

```
https://trusted.com/login?next=/account            → 302 Location: /account      (fine)
https://trusted.com/login?next=https://evil.site/  → 302 Location: https://evil.site/   (open redirect)
https://trusted.com/login?next=//evil.site/        → 302 Location: //evil.site/   (bypasses "must start with /")
```

## Why it happens

A `next` / `return` / `redirect` / `url` parameter is meant for on-site
navigation, but the code echoes it straight into the `Location` header. Weak fixes
fail predictably: "must start with `/`" is beaten by `//evil.site` (protocol-
relative — the browser treats it as `https://evil.site`); a blocklist of `http://`
is beaten by `https:/evil` or whitespace/encoding tricks.

## Why attackers want it

- **Phishing**: the URL bar shows the real, trusted domain before the bounce.
- **OAuth/token theft**: if the redirect target isn't strictly validated, an
  attacker-controlled `redirect_uri` receives the auth `code` or token.
- **SSRF/filter chaining**: an open redirect on an allowlisted host can smuggle a
  request to an internal target.

## How to find it (what the attack automates)

1. Find redirecting params: `redirect`, `next`, `return`, `returnUrl`, `url`,
   `dest`, `continue`, `r`.
2. Send a destination to a **sentinel host** you'd never host, in three forms:
   absolute `https://host/`, protocol-relative `//host/`, and `https:/host`.
3. If the response is a **3xx whose `Location` resolves to that host**, it's an
   open redirect.

## False-positive traps (why the detector is narrow)

`nissayon/attacks/open_redirect.py::redirects_offsite` only fires when a **3xx**
`Location` **resolves to the sentinel host**. A relative Location (`/dashboard`),
no redirect, or a redirect that stays on-site is reported safe. It parses
protocol-relative values correctly so `//host` is caught (not missed) and a path
like `/https://x` is not mistaken for off-site.

## How to fix it (the defense nissayon reports)

> Never redirect to a raw user-supplied URL. Allowlist internal paths or known
> hosts, reject absolute and protocol-relative (//host) targets, and map redirect
> intents to server-side keys instead of full URLs.

## Practice it (authorized lab)

```bash
export NISSAYON_TARGET=http://localhost:3000
export NISSAYON_REDIRECT_PATH='/redirect'   # an endpoint that bounces to a param
export NISSAYON_REDIRECT_PARAM='to'
python -m nissayon --target "$NISSAYON_TARGET" -f text
# or: pytest -k open_redirect
```

**Rules of engagement:** only your own apps, deliberately-vulnerable labs, or a
target whose policy authorizes it and lists it in scope. Report it with the
concrete impact (phishing on the trusted domain, or the OAuth chain) — a bare
open redirect with no impact is often out of scope.
