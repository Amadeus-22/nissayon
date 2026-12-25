"""Run every attack against a target and collect the findings. This is the one
path both the CLI and the pytest suite build on, so what is tested and what is
reported never drift apart (DRY)."""
from __future__ import annotations

from .attack import Finding
from .attacks import all_attacks  # importing the package registers every attack


def run_all(target) -> list[Finding]:
    findings: list[Finding] = []
    for attack in all_attacks():
        findings.extend(attack.run(target))
    # Vulnerabilities first (failed defenses), most severe first within that.
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    return sorted(findings, key=lambda f: (f.passed, -order.get(f.severity, 0)))
