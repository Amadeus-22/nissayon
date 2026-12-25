"""Attack: reflected XSS (Cross-Site Scripting). Send a unique probe into a
parameter and check whether it comes back in the HTML **unescaped** — i.e. the
raw `<svg onload=…>` appears verbatim, not entity-encoded. If it does, the page
will execute attacker markup in the victim's browser.

Active: runs only with a `target.xss` config (endpoint + param). The judgement,
`is_reflected_xss`, is pure and tested; `run` sends the probe. Reflected XSS is
the starting point — stored XSS and context-specific breaks are found by hand
from here; this catches the common "input echoed straight into the page" case.
"""
from __future__ import annotations

import secrets

from ..attack import Attack, Finding, register

# The dangerous part is a tag that fires without user interaction; the marker is
# a unique token so we never match unrelated page content.
PROBE_TEMPLATE = '"><svg/onload=alert(1)>{marker}'


def is_reflected_xss(body, payload, marker) -> tuple[bool, str]:
    """Pure: did the probe come back able to execute? Verbatim payload = the app
    did not encode output → reflected XSS. Marker present but payload absent = the
    input was reflected but HTML-encoded (the defense held). Marker absent = the
    input wasn't reflected here at all."""
    text = body or ""
    if payload in text:
        return True, "probe reflected verbatim, unescaped — the markup will execute (reflected XSS)"
    if marker in text:
        return False, "input reflected but HTML-encoded — output encoding held"
    return False, "probe not reflected in this response"


@register
class XssAttack(Attack):
    name = "xss"

    def run(self, target) -> list[Finding]:
        cfg = getattr(target, "xss", None)
        if not cfg:
            return []

        param = cfg.get("param", "q")
        method = (cfg.get("method") or "GET").upper()
        marker = "nxss" + secrets.token_hex(4)
        payload = PROBE_TEMPLATE.format(marker=marker)

        if method == "POST":
            resp = target.post_json(cfg["path"], {param: payload})
        else:
            import urllib.parse
            query = urllib.parse.urlencode({param: payload})
            sep = "&" if "?" in cfg["path"] else "?"
            resp = target.get(f"{cfg['path']}{sep}{query}")

        vulnerable, reason = is_reflected_xss(resp.body, payload, marker)
        return [Finding("xss", f"{cfg['path']} [{param}]", "high",
                        passed=not vulnerable, defense_id="xss", detail=reason)]
