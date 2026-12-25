"""nissayon — attack-driven security testing.

nissayon (Hebrew: *a trial, a putting to the test*) is the offensive counterpart
of the suite. shomer prevents, galah reveals, mishmar orchestrates — all
defensive. nissayon *attacks* a target to prove whether those defenses actually
hold: each pytest test is an attack, a failure is a live vulnerability, and the
failure message carries the defense. It closes the loop: detect → fix → prove.

Point it only at targets you own or are explicitly authorized to test
(deliberately vulnerable labs such as OWASP Juice Shop, or your own apps).
"""
__version__ = "0.1.0"
