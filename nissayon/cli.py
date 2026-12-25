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
from .fromenv import (
    bac_from_env,
    idor_from_env,
    login_from_env,
    open_redirect_from_env,
    sqli_from_env,
    ssrf_from_env,
    xss_from_env,
)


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
    target.login = login_from_env()
    target.idor = idor_from_env()
    target.bac = bac_from_env()
    target.ssrf = ssrf_from_env()
    target.sqli = sqli_from_env()
    target.xss = xss_from_env()
    target.open_redirect = open_redirect_from_env()
    findings = run_all(target)

    render = {"json": report.to_json, "markdown": report.to_markdown}.get(args.format, report.to_text)
    sys.stdout.write(render(args.target, findings))

    return 1 if any(not f.passed for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
