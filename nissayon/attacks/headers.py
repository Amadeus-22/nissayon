"""Attack: the security response headers a target should set. Passive — one GET
— but it proves what an attacker sees. The judgement (`evaluate`) is pure, so it
is tested with a fixture; `run` only does the request."""
from __future__ import annotations

from ..attack import Attack, Finding, register

# (header, defense id, severity) — the one list; defenses live in defenses.py (DRY).
EXPECTED = [
    ("strict-transport-security", "hsts", "medium"),
    ("content-security-policy", "csp", "medium"),
    ("x-content-type-options", "nosniff", "low"),
    ("x-frame-options", "frame_options", "low"),
]


def evaluate(headers_lower: dict[str, str]) -> list[Finding]:
    """Pure judgement over a lowercased header map."""
    out: list[Finding] = []
    for header, defense_id, sev in EXPECTED:
        present = bool(headers_lower.get(header, "").strip())
        out.append(Finding("headers", header, sev, passed=present,
                            defense_id=defense_id, detail="" if present else f"{header} not set"))
    server = headers_lower.get("server", "")
    leaks = any(c.isdigit() for c in server)
    out.append(Finding("headers", "server", "low", passed=not leaks,
                        defense_id="server_disclosure", detail=server if leaks else ""))
    return out


@register
class HeadersAttack(Attack):
    name = "headers"

    def run(self, target) -> list[Finding]:
        return evaluate(target.get("/").headers)
