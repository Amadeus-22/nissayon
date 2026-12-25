<h1 align="center">nissayon</h1>

<p align="center"><em>Attack-driven security testing — each pytest test is an attack, a failure is a vulnerability, and the failure carries its defense.</em></p>

<p align="center">
  <a href="https://github.com/Amadeus-22/nissayon/actions/workflows/ci.yml"><img src="https://github.com/Amadeus-22/nissayon/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/pytest-driven-0A9EDC?logo=pytest&logoColor=white" alt="pytest">
  <img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT">
</p>

<p align="center"><code>nissayon</code> (Hebrew: <em>a trial, a putting to the test</em>) is the offensive counterpart of the suite. <a href="https://github.com/Amadeus-22/shomer">shomer</a> prevents, <a href="https://github.com/Amadeus-22/galah">galah</a> reveals, <a href="https://github.com/Amadeus-22/mishmar">mishmar</a> orchestrates — all defensive. nissayon <strong>attacks</strong> a target to prove whether those defenses actually hold. It closes the loop: <strong>detect → fix → prove</strong>.</p>

---

## ⚠️ Authorized targets only

nissayon sends real attacks (SQLi payloads, probing requests). Point it **only**
at a target you own or are explicitly authorized to test — a deliberately
vulnerable lab (OWASP Juice Shop, DVWA) or your own application. Live attacks
run only when you set `NISSAYON_TARGET`; there is no default target.

## The idea

Each attack is a test. Run it against a target and:

- ✅ **passes** → the defense is in place
- ❌ **fails** → a live vulnerability, and the message **is the fix**

```python
def test_attack(target, attack):
    failed = [f for f in attack.run(target) if not f.passed]
    assert not failed, "\n".join(defense(f.defense_id) for f in failed)
```

Because the tests re-run, a hole you closed can never silently come back — it is
**security regression testing**. The same attacks also emit a Markdown/JSON
**attack → defense diagnostic** for a PR comment or for [mishmar](https://github.com/Amadeus-22/mishmar) to ingest.

## Architecture

Each attack is a self-registered class; the judgement it relies on is a pure
function, so it is unit-tested with a fixture (no target needed) and the live
test only wires it to pytest.

```mermaid
flowchart LR
  target([authorized target]) --> run[diagnose.run_all]
  subgraph attacks ["attacks · one class each, self-registered"]
    direction TB
    headers[headers]
    tls[tls]
    sqli[sqli]
  end
  run --> attacks
  attacks -->|Finding passed=False → vuln| run
  run --> pytest([pytest: one test per attack])
  run --> report[report]
  report --> out([text · JSON · Markdown])
  out -. JSON .-> mishmar([mishmar: the core ingests it])
```

| Part | Knows | Does **not** know |
|---|---|---|
| `attack` | how to attack one thing | pytest, the report |
| `defenses` | the remediation per attack id | how the attack is run |
| `report` | findings | how they were gathered |

```
nissayon/attack.py     the Attack base + Finding + registry (OO, open/closed)
nissayon/attacks/      one class per attack: headers, tls, sqli (orthogonal)
nissayon/defenses.py   one remediation per attack id (DRY)
nissayon/diagnose.py   run every attack against a target
nissayon/report.py     text · JSON · Markdown (a separate concern)
nissayon/client.py     a stdlib HTTP client (keeps the one dep = pytest)
conftest.py            the target fixture + the live-attack gate
```

## Run

```bash
pip install -e .

# a local OWASP Juice Shop lab:
export NISSAYON_TARGET=http://localhost:3000
export NISSAYON_LOGIN_PATH=/rest/user/login

pytest -v                         # each attack is a test; a fail = a vulnerability
python -m nissayon -f markdown    # the attack → defense diagnostic
python -m nissayon -f json        # machine-readable, for mishmar
```

Exit code is `1` when any attack found a vulnerability, `0` otherwise.

## Attacks

| Attack | What it proves |
|---|---|
| `headers` | missing HSTS, CSP, X-Content-Type-Options, X-Frame-Options; server-version disclosure |
| `tls` | the target negotiates a weak TLS version (&lt; 1.2) |
| `sqli` | a login endpoint can be bypassed with SQL-injection payloads |

Adding an attack is **one class** in `attacks/` that calls `@register` — nothing
else changes (open/closed). Next: reflected/stored XSS, IDOR, open redirect.

## The suite

| Side | Project | Role |
|---|---|---|
| offensive | **nissayon** (this) | attack to prove the defenses hold |
| defensive | [shomer](https://github.com/Amadeus-22/shomer) | code, deps, secrets (Go) |
| defensive | [galah](https://github.com/Amadeus-22/galah) | external surface (Go) |
| core | [mishmar](https://github.com/Amadeus-22/mishmar) | orchestrates and ingests all of them |

## Tests

```bash
pytest -v        # unit tests always run; live attacks run only with NISSAYON_TARGET
```
