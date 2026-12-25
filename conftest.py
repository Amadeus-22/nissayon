"""pytest wiring: the `target` fixture and the live-attack gate.

Live attacks need a real, authorized target. They run only when NISSAYON_TARGET
is set; otherwise they are skipped, so `pytest` is green in CI without a target
and the unit tests (pure judgement) still run.
"""
import os

import pytest

from nissayon.client import Target
from nissayon.fromenv import (
    bac_from_env,
    idor_from_env,
    login_from_env,
    open_redirect_from_env,
    sqli_from_env,
    ssrf_from_env,
    xss_from_env,
)


def pytest_collection_modifyitems(config, items):
    if os.getenv("NISSAYON_TARGET"):
        return
    skip = pytest.mark.skip(reason="set NISSAYON_TARGET to run live attacks (authorized targets only)")
    for item in items:
        if "live" in item.keywords:
            item.add_marker(skip)


@pytest.fixture
def target():
    base = os.getenv("NISSAYON_TARGET")
    if not base:
        pytest.skip("NISSAYON_TARGET not set")
    t = Target(base)
    t.login = login_from_env()
    t.idor = idor_from_env()
    t.bac = bac_from_env()
    t.ssrf = ssrf_from_env()
    t.sqli = sqli_from_env()
    t.xss = xss_from_env()
    t.open_redirect = open_redirect_from_env()
    return t
