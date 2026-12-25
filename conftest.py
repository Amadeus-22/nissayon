"""pytest wiring: the `target` fixture and the live-attack gate.

Live attacks need a real, authorized target. They run only when NISSAYON_TARGET
is set; otherwise they are skipped, so `pytest` is green in CI without a target
and the unit tests (pure judgement) still run.
"""
import os

import pytest

from nissayon.client import Target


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
    login_path = os.getenv("NISSAYON_LOGIN_PATH")
    if login_path:
        t.login = {
            "path": login_path,
            "user_field": os.getenv("NISSAYON_LOGIN_USER_FIELD", "email"),
            "pass_field": os.getenv("NISSAYON_LOGIN_PASS_FIELD", "password"),
        }
    return t
