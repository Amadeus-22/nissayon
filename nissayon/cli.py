"""The nissayon command: attack an authorized target and print the diagnostic.
Wiring only — the attacks, the diagnosis and the formats live elsewhere.

    python -m nissayon --target http://localhost:3000 -f markdown
"""
from __future__ import annotations

import argparse
import os
import sys

from . import report
from .client import Target
from .diagnose import run_all


def _login_from_env() -> dict | None:
    path = os.getenv("NISSAYON_LOGIN_PATH")
    if not path:
        return None
    return {
        "path": path,
        "user_field": os.getenv("NISSAYON_LOGIN_USER_FIELD", "email"),
        "pass_field": os.getenv("NISSAYON_LOGIN_PASS_FIELD", "password"),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="nissayon", description="Attack an authorized target and report defenses.")
    ap.add_argument("-t", "--target", default=os.getenv("NISSAYON_TARGET"),
                    help="base URL of an AUTHORIZED target (or NISSAYON_TARGET)")
    ap.add_argument("-f", "--format", default="text", choices=["text", "json", "markdown"])
    args = ap.parse_args(argv)

    if not args.target:
        print("nissayon: a target is required (--target or NISSAYON_TARGET)", file=sys.stderr)
        print("Only test targets you own or are authorized to test.", file=sys.stderr)
        return 2

    target = Target(args.target)
    target.login = _login_from_env()
    findings = run_all(target)

    render = {"json": report.to_json, "markdown": report.to_markdown}.get(args.format, report.to_text)
    sys.stdout.write(render(args.target, findings))

    return 1 if any(not f.passed for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
