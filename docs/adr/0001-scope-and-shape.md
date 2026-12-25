# 0001 — Scope and shape

## Context
The suite is defensive: shomer prevents (code, deps, secrets), galah reveals the
external surface, mishmar orchestrates. None of them proves that a recommended
fix was actually applied. A missing security header or an injectable login is
only truly closed when an attack against it fails.

## Decision
nissayon (Hebrew: *a trial, a putting to the test*) is the offensive counterpart.
Each attack is a self-registered class returning Findings; a Finding records
whether the defense held. The same attack classes feed two consumers:

- **pytest** — one test per attack, so a vulnerability is a failing test and the
  failure message is the defense. Re-running is security regression testing.
- **the diagnostic** — `diagnose.run_all` → a text/JSON/Markdown "attack →
  defense" report, which mishmar (the core) ingests so it is aware of the
  offensive results too.

The parts are orthogonal and obey OO / DRY:

- an **attack** is a class (OO) that knows how to attack one thing; adding one
  is a single file calling `@register` (open/closed);
- the judgement each attack relies on is a **pure function** in the same module,
  unit-tested with a fixture — no target needed in CI;
- **defenses** live once, keyed by id (DRY), used as the assertion message and
  embedded in the report.

## Consequences
- The one dependency is pytest; the HTTP client is standard library.
- Live attacks run only when `NISSAYON_TARGET` is set, and only against targets
  the operator owns or is authorized to test. CI runs the unit tests and skips
  the live attacks, staying green without a target.
- nissayon emits JSON so mishmar can ingest it — the core stays aware of the
  whole suite, offensive side included.
- Later attacks (XSS, IDOR, open redirect) are new classes; the shape does not
  change.
