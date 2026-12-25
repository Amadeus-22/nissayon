"""The defenses — one remediation per attack class, kept in one place (DRY) so a
failing test always tells you how to fix it. A test references a defense by id;
`defense(id)` is used as the assertion message, so the fix shows up right where
the vulnerability is proven.
"""
from __future__ import annotations

DEFENSES: dict[str, str] = {
    "hsts": (
        "Set Strict-Transport-Security (e.g. 'max-age=31536000; includeSubDomains'). "
        "Without it a first request can be downgraded to HTTP and hijacked."
    ),
    "csp": (
        "Set a Content-Security-Policy that restricts script sources. "
        "It is the strongest mitigation against injected/stored scripts (XSS)."
    ),
    "nosniff": "Set X-Content-Type-Options: nosniff so the browser does not MIME-sniff responses.",
    "frame_options": "Set X-Frame-Options: DENY (or a frame-ancestors CSP) to prevent clickjacking.",
    "server_disclosure": "Remove or generalize the Server header so it does not leak software and version.",
    "weak_tls": "Disable TLS 1.0/1.1 at the server; serve only TLS 1.2 and 1.3.",
    "cert_expiry": "Renew the certificate and automate renewal (e.g. ACME) well before expiry.",
    "sqli": (
        "Use parameterized queries / an ORM with bound parameters; never build SQL by string "
        "concatenation. Validate and reject auth input that changes the query shape."
    ),
    "xss": (
        "Output-encode user content for its context (HTML/attribute/JS) and set a strict CSP. "
        "Treat every stored value as untrusted when rendering."
    ),
    "idor": (
        "Enforce object-level authorization on every request: check that the authenticated user "
        "owns or may access the referenced id. Do not rely on unguessable ids."
    ),
    "access_control": (
        "Enforce function/endpoint-level authorization server-side on every protected route: "
        "deny by default and check the caller's role/permission before acting. Never rely on the "
        "UI hiding a link — the endpoint must reject the request itself (401/403)."
    ),
    "ssrf": (
        "Don't let user input choose what the server fetches. Allowlist the exact hosts/schemes "
        "permitted, resolve and reject private/link-local ranges (127.0.0.0/8, 169.254.0.0/16, "
        "10/8, 172.16/12, 192.168/16, ::1), disable redirects and non-HTTP schemes (file://, "
        "gopher://), and never expose cloud metadata (require IMDSv2)."
    ),
    "open_redirect": (
        "Never redirect to a raw user-supplied URL. Allowlist internal paths or known hosts, "
        "reject absolute and protocol-relative (//host) targets, and map redirect intents to "
        "server-side keys instead of full URLs."
    ),
}


def defense(finding_id: str) -> str:
    """Return the remediation for an attack id. Raises KeyError on an unknown id,
    so a test can never silently reference a defense that does not exist."""
    return DEFENSES[finding_id]
