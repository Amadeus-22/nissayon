"""Attack: Broken Access Control — missing function/endpoint-level authorization
(OWASP A01, the "forced browsing" case). Active, so it runs only when the target
carries a `bac` config listing the paths that are SUPPOSED to require auth.

The idea: ask for each protected route **without any credentials**. Proper access
control denies it (401/403), hides it (404), or bounces it to a login (3xx). If it
answers 200 to an anonymous caller, the authorization check is missing — the UI
may hide the button, but the endpoint itself must say no.

`is_exposed` is a pure function tested with fixtures; `run` does the requests.
This is the sibling of the idor attack: idor is *object*-level authz (another
user's id), this is *function*-level authz (a route you shouldn't reach at all).
"""
from __future__ import annotations

from ..attack import Attack, Finding, register

_REDIRECTS = {301, 302, 303, 307, 308}


def is_exposed(resp) -> tuple[bool, str]:
    """Pure judgement for ONE unauthenticated request to a should-be-protected
    path. Returns (exposed, reason). Only a 200 to an anonymous caller is a
    missing-access-control finding; a denial, a redirect to login, or a 404 means
    the control held (or the path simply isn't there)."""
    if resp.status in (401, 403):
        return False, f"denied ({resp.status}) — access control enforced"
    if resp.status == 404:
        return False, "404 — route absent or hidden"
    if resp.status in _REDIRECTS:
        loc = resp.header("location")
        return False, f"redirect ({resp.status}{', -> ' + loc if loc else ''}) — likely to login"
    if resp.status == 200:
        return True, "200 to an unauthenticated caller — endpoint is not protected"
    return False, f"status {resp.status} — not a confirmed exposure"


@register
class AccessControlAttack(Attack):
    name = "access_control"

    def run(self, target) -> list[Finding]:
        cfg = getattr(target, "bac", None)
        if not cfg or not cfg.get("protected_paths"):
            return []  # no protected paths declared; nothing to attack

        findings: list[Finding] = []
        for path in cfg["protected_paths"]:
            resp = target.get(path)  # deliberately no auth headers
            exposed, reason = is_exposed(resp)
            findings.append(Finding(
                "access_control", path, "high",
                passed=not exposed, defense_id="access_control", detail=reason,
            ))
        return findings
