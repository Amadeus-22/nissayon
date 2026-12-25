# SSRF — Server-Side Request Forgery

> **OWASP A10:2021.** High impact and very well paid in large programs (NASA/DoD):
> one SSRF into cloud metadata can yield credentials for the whole account. It is
> partly findable by a tool, but confirming the *blind* case needs an out-of-band
> listener — the `ssrf` attack in nissayon does both halves.

## What it is, in one sentence

The app takes a URL from the user and **the server** fetches it, so the attacker
makes the server request things only the server can reach — its own localhost,
internal services, or the cloud **metadata** endpoint.

```
POST /api/import  {"url":"https://example.com/logo.png"}        ← intended
POST /api/import  {"url":"http://169.254.169.254/latest/meta-data/iam/security-credentials/"}
                                                                 ← SSRF: steals cloud creds
POST /api/import  {"url":"file:///etc/passwd"}                   ← SSRF -> local file read
```

## Why it happens

A feature needs to fetch a remote resource (import an image, render a link
preview, call a webhook, generate a PDF from a URL). The code passes the
user-supplied URL straight to an HTTP client with **no allowlist** and no check of
where it resolves. The server sits *inside* the trust boundary, so it can reach
`127.0.0.1`, `10.x`, and `169.254.169.254` that the attacker never could.

Why it's so dangerous on cloud: the metadata service at `169.254.169.254` hands
out temporary IAM credentials to anything that asks from the instance. SSRF →
metadata → credentials → the account.

## How to find it (what the attack automates)

1. Find any input that becomes a server-side fetch: `url=`, `image_url`,
   `callback`, `webhook`, `redirect`, `src`, `feed`, "import from URL", "fetch".
2. Point it at internal targets and read the result:
   - **in-band** — the app returns the fetched body; look for metadata markers
     (`ami-id`, `instance-id`, `iam/security-credentials`, `computeMetadata`) or
     `root:x:0:0` from `file:///etc/passwd`. Reflected = confirmed.
   - **blind** — the app fetches but shows you nothing. Point it at a URL you
     control (an out-of-band listener: interactsh, webhook.site, Burp
     Collaborator). A hit on your listener, with the server's IP, is the proof.
3. Bypasses to try when a naive blocklist exists: `http://127.0.0.1` →
   `http://127.1`, `http://0`, `http://[::1]`, decimal/octal IPs, a domain that
   resolves to `169.254.169.254`, an open redirect that lands on the internal URL,
   and alternate schemes (`gopher://`, `dict://`).

## False-positive traps (why the detector is careful)

`nissayon/attacks/ssrf.py::reflects_internal` only calls it SSRF when a
**server-internal marker** is echoed back — a value you could not have obtained
from outside. A plain 200 is **not** a finding, and the detector says so,
reminding you that **blind SSRF never reflects** — so a clean in-band result means
"use the canary", not "safe". nissayon itself never contacts the internal targets;
it only asks the authorized app to.

## How to fix it (the defense nissayon reports)

> Don't let user input choose what the server fetches. Allowlist the exact
> hosts/schemes permitted, resolve and reject private/link-local ranges
> (127/8, 169.254/16, 10/8, 172.16/12, 192.168/16, ::1), disable redirects and
> non-HTTP schemes (file://, gopher://), and never expose cloud metadata
> (require IMDSv2).

The subtle part: validate **after** DNS resolution (a hostname can resolve to a
private IP), and re-validate after every redirect, or just disable redirects.

## Practice it (authorized lab)

```bash
export NISSAYON_TARGET=http://localhost:3000
export NISSAYON_SSRF_PATH='/api/import'       # an endpoint that fetches a URL
export NISSAYON_SSRF_PARAM='url'
export NISSAYON_SSRF_METHOD='POST'
# optional, for blind SSRF — a listener you control:
export NISSAYON_SSRF_CANARY='https://<your-id>.oast.fun'
python -m nissayon --target "$NISSAYON_TARGET" -f text
# or: pytest -k ssrf
```

**Rules of engagement:** only your own apps, deliberately-vulnerable labs, or a
target whose policy authorizes it and lists it in scope. Hitting cloud metadata or
internal hosts is high-impact — do it **only** where you are authorized, read just
enough to prove it, and never use credentials you retrieve.
