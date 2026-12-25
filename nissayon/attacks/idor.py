"""Attack: IDOR / BOLA — Insecure Direct Object Reference (a.k.a. Broken Object
Level Authorization, OWASP API #1). Active, so it runs only when the target
carries an `idor` config; without it there is nothing to attack and it returns
no findings — same gate as the sqli attack.

The idea, in one line: the server trusts the object id in the request instead of
checking that the *authenticated caller* may see that object. So we log in as one
real user and then ask for a second user's object by its id. Proper object-level
authorization denies that (401/403, or 404 to not even confirm existence). If our
session reads the victim's data, the authorization is missing.

The judgement — `is_vulnerable` — is a pure function tested with fixtures; `run`
does the login and the two requests. Point this only at an authorized target.
"""
from __future__ import annotations

from ..attack import Attack, Finding, register


def _find_str(obj, key: str) -> str:
    """Pull the first string value stored under `key` anywhere in a JSON doc
    (login responses nest the token differently per framework). Empty if absent."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == key and isinstance(v, str):
                return v
            found = _find_str(v, key)
            if found:
                return found
    elif isinstance(obj, list):
        for v in obj:
            found = _find_str(v, key)
            if found:
                return found
    return ""


def is_vulnerable(baseline, probe, victim_marker: str = "") -> tuple[bool, bool, str]:
    """Pure IDOR judgement from two responses made with the SAME (attacker)
    session: `baseline` fetched the attacker's OWN object, `probe` fetched the
    VICTIM's object by id. Returns (vulnerable, confirmed, reason).

    `confirmed` is True only when a victim-only marker proves the data isn't the
    attacker's own — the low-false-positive signal. A bare 200 with a body is
    suspicious but not proof (some endpoints return 200 for anything), so it is
    reported vulnerable-but-unconfirmed, for a human to verify.
    """
    # If our OWN object isn't reachable, the session or the path is wrong and the
    # test proves nothing — never cry IDOR off a broken baseline.
    if baseline.status != 200:
        return False, False, (
            f"baseline (own object) returned {baseline.status}; auth/path wrong, test inconclusive"
        )
    # Object-level authorization denies another user's object. 404 counts as a
    # defense: not confirming existence is a valid, even preferable, response.
    if probe.status in (401, 403, 404):
        return False, False, f"victim object denied (status {probe.status}) — authorization enforced"
    if probe.status != 200:
        return False, False, f"victim object returned {probe.status}; not a confirmed IDOR"
    if not (probe.body or "").strip():
        return False, False, "victim object returned an empty body; no data exposed"
    if victim_marker:
        if victim_marker in probe.body:
            return True, True, f"attacker session read victim-only data (marker {victim_marker!r} present)"
        # 200 + body but the victim marker is absent: likely a shared or the
        # attacker's own resource echoed back, not a cross-user read.
        return False, False, (
            f"200 with a body but victim marker {victim_marker!r} absent — likely shared/own data, not IDOR"
        )
    return True, False, (
        "200 with a body on the victim's object, but no marker was given to prove ownership — CONFIRM MANUALLY"
    )


def _authenticate(target, cfg) -> dict | None:
    """Log in as the attacker and return the headers that carry the session
    (bearer token and/or cookie). None means the login did not yield anything we
    can replay, so the IDOR cannot be tested."""
    resp = target.post_json(cfg["login_path"], {
        cfg.get("user_field", "email"): cfg["username"],
        cfg.get("pass_field", "password"): cfg["password"],
    })
    headers: dict = {}
    token = _find_str(resp.json, "token")
    if token:
        headers["Authorization"] = "Bearer " + token
    cookie = resp.header("set-cookie")
    if cookie:
        headers["Cookie"] = cookie.split(";", 1)[0]  # keep just name=value
    return headers or None


@register
class IdorAttack(Attack):
    name = "idor"

    def run(self, target) -> list[Finding]:
        cfg = getattr(target, "idor", None)
        if not cfg:
            return []  # no idor config; nothing to attack

        session = _authenticate(target, cfg)
        if session is None:
            return [Finding("idor", cfg["resource"], "medium", passed=True, defense_id="idor",
                            detail="could not authenticate with the given credentials; IDOR not tested")]

        own = cfg["resource"].format(id=cfg["own_id"])
        other = cfg["resource"].format(id=cfg["victim_id"])
        baseline = target.get(own, headers=session)
        probe = target.get(other, headers=session)

        vulnerable, confirmed, reason = is_vulnerable(baseline, probe, cfg.get("victim_marker", ""))
        if not vulnerable:
            return [Finding("idor", other, "high", passed=True, defense_id="idor", detail=reason)]
        # Confirmed cross-user read is high; an unconfirmed 200 is medium so the
        # report flags it for manual verification instead of over-claiming.
        severity = "high" if confirmed else "medium"
        return [Finding("idor", other, severity, passed=False, defense_id="idor", detail=reason)]
