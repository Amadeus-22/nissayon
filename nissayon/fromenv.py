"""Build the optional attack configs from environment variables, in one place.

The CLI (`python -m nissayon`) and the pytest fixture both need the same login
and IDOR settings; keeping the parsing here means there is a single source of
truth (DRY) and the two entry points can never drift apart.
"""
from __future__ import annotations

import os


def login_from_env() -> dict | None:
    """Login config for the sqli attack (path + field names). None = not set."""
    path = os.getenv("NISSAYON_LOGIN_PATH")
    if not path:
        return None
    return {
        "path": path,
        "user_field": os.getenv("NISSAYON_LOGIN_USER_FIELD", "email"),
        "pass_field": os.getenv("NISSAYON_LOGIN_PASS_FIELD", "password"),
    }


def bac_from_env() -> dict | None:
    """Broken-access-control config: a comma-separated list of paths that are
    supposed to require authentication. None unless NISSAYON_BAC_PATHS is set."""
    paths = os.getenv("NISSAYON_BAC_PATHS")
    if not paths:
        return None
    protected = [p.strip() for p in paths.split(",") if p.strip()]
    return {"protected_paths": protected} if protected else None


def sqli_from_env() -> dict | None:
    """Injectable endpoint for the error-based and time-based SQLi techniques
    (the login-bypass technique uses login_from_env instead). None unless
    NISSAYON_SQLI_PATH is set."""
    path = os.getenv("NISSAYON_SQLI_PATH")
    if not path:
        return None
    return {
        "path": path,
        "param": os.getenv("NISSAYON_SQLI_PARAM", "q"),
        "method": os.getenv("NISSAYON_SQLI_METHOD", "GET"),
        "sleep_seconds": int(os.getenv("NISSAYON_SQLI_SLEEP", "5")),
    }


def open_redirect_from_env() -> dict | None:
    """Open-redirect target: endpoint + the redirect/next/return param. None
    unless NISSAYON_REDIRECT_PATH is set."""
    path = os.getenv("NISSAYON_REDIRECT_PATH")
    if not path:
        return None
    return {
        "path": path,
        "param": os.getenv("NISSAYON_REDIRECT_PARAM", "redirect"),
    }


def xss_from_env() -> dict | None:
    """Reflected-XSS probe target: endpoint + param that echoes input into HTML.
    None unless NISSAYON_XSS_PATH is set."""
    path = os.getenv("NISSAYON_XSS_PATH")
    if not path:
        return None
    return {
        "path": path,
        "param": os.getenv("NISSAYON_XSS_PARAM", "q"),
        "method": os.getenv("NISSAYON_XSS_METHOD", "GET"),
    }


def ssrf_from_env() -> dict | None:
    """SSRF config: the endpoint that fetches a user-supplied URL and its field.
    None unless NISSAYON_SSRF_PATH is set. NISSAYON_SSRF_CANARY (optional) is an
    out-of-band URL you control, for catching blind SSRF on your own listener."""
    path = os.getenv("NISSAYON_SSRF_PATH")
    if not path:
        return None
    cfg = {
        "path": path,
        "param": os.getenv("NISSAYON_SSRF_PARAM", "url"),
        "method": os.getenv("NISSAYON_SSRF_METHOD", "GET"),
    }
    canary = os.getenv("NISSAYON_SSRF_CANARY")
    if canary:
        cfg["canary"] = canary
    return cfg


def idor_from_env() -> dict | None:
    """IDOR config: real attacker credentials plus a resource carrying an {id}.
    None unless resource, user and password are all present — IDOR cannot be
    tested without a real session to replay against another user's object."""
    resource = os.getenv("NISSAYON_IDOR_RESOURCE")  # e.g. /api/Basket/{id}
    user = os.getenv("NISSAYON_IDOR_USER")
    password = os.getenv("NISSAYON_IDOR_PASS")
    if not (resource and user and password):
        return None
    return {
        "login_path": os.getenv("NISSAYON_IDOR_LOGIN_PATH", os.getenv("NISSAYON_LOGIN_PATH", "/rest/user/login")),
        "user_field": os.getenv("NISSAYON_LOGIN_USER_FIELD", "email"),
        "pass_field": os.getenv("NISSAYON_LOGIN_PASS_FIELD", "password"),
        "username": user,
        "password": password,
        "resource": resource,
        "own_id": os.getenv("NISSAYON_IDOR_OWN_ID", "1"),
        "victim_id": os.getenv("NISSAYON_IDOR_VICTIM_ID", "2"),
        "victim_marker": os.getenv("NISSAYON_IDOR_VICTIM_MARKER", ""),
    }
