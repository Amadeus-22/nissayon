"""The attack seam. Each attack is a class that runs against a target and
returns Findings; it knows nothing about pytest, the report, or how the result
is consumed. Adding an attack is one file with a class that calls @register —
nothing else changes (open/closed), the same orthogonality the Go tools hold.

A Finding records whether the defense held (`passed`), so the same attack
classes feed both the pytest suite and the JSON/Markdown diagnostic (DRY): one
source of truth for what is tested and how it is fixed.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Finding:
    attack: str          # which attack produced it (headers, tls, sqli, …)
    check: str           # the specific thing checked (a header name, "login", …)
    severity: str        # low | medium | high | critical
    passed: bool         # True = the defense held; False = vulnerable
    defense_id: str      # key into defenses.DEFENSES — the remediation
    detail: str = ""     # evidence (the leaked value, the payload that worked)


class Attack:
    """Base attack. Subclasses set `name` and implement `run`, which returns one
    Finding per thing it checked. `run` does the I/O; the judgement it relies on
    is a pure function in the same module, so it is unit-tested without a target."""

    name: str = ""

    def run(self, target) -> list[Finding]:  # pragma: no cover - interface
        raise NotImplementedError


_registry: dict[str, Attack] = {}


def register(cls: type[Attack]) -> type[Attack]:
    """Class decorator: register one instance of the attack by its name."""
    _registry[cls.name] = cls()
    return cls


def all_attacks() -> list[Attack]:
    """Every registered attack, ordered by name for a stable run."""
    return [_registry[name] for name in sorted(_registry)]


def get(name: str) -> Attack | None:
    return _registry.get(name)
