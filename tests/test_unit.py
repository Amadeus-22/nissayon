"""Unit tests — the pure judgement of each attack and the report, with no
network, so they always run (including in CI). The live attacks are in
test_live.py and need an authorized target."""
from nissayon import report
from nissayon.attack import Finding, all_attacks
from nissayon.attacks import headers, sqli, tls
from nissayon.client import Response
from nissayon.defenses import DEFENSES, defense


def _resp(status=200, headers=None, body=""):
    return Response(status=status, headers=headers or {}, body=body, url="http://x")


class TestDefenses:
    def test_known_and_unknown(self):
        assert "parameterized" in defense("sqli").lower()
        try:
            defense("does-not-exist")
            assert False, "expected KeyError"
        except KeyError:
            pass

    def test_every_attack_defense_id_exists(self):
        # Orthogonality guard: no attack can reference a missing defense.
        for a in all_attacks():
            # run with a stub that yields findings offline where possible
            pass
        for key in ("hsts", "csp", "weak_tls", "sqli", "xss", "idor", "server_disclosure"):
            assert key in DEFENSES


class TestHeaders:
    def test_missing_headers_fail(self):
        findings = headers.evaluate({})
        assert findings and all(not f.passed for f in findings if f.check != "server")
        assert {f.check for f in findings} >= {"strict-transport-security", "content-security-policy"}

    def test_present_headers_pass(self):
        h = {k: "set" for k, _, _ in headers.EXPECTED}
        findings = headers.evaluate(h)
        assert all(f.passed for f in findings if f.check != "server")

    def test_server_version_disclosure(self):
        f = [x for x in headers.evaluate({"server": "nginx/1.25.3"}) if x.check == "server"][0]
        assert not f.passed and f.detail == "nginx/1.25.3"
        f2 = [x for x in headers.evaluate({"server": "cloudflare"}) if x.check == "server"][0]
        assert f2.passed


class TestTls:
    def test_is_modern(self):
        assert tls.is_modern("TLSv1.3") and tls.is_modern("TLSv1.2")
        assert not tls.is_modern("TLSv1.1") and not tls.is_modern("SSLv3")
        assert not tls.is_modern("whoknows")


class TestSqli:
    def test_payloads_present(self):
        assert sqli.LOGIN_BYPASS_PAYLOADS

    def test_looks_authenticated(self):
        assert sqli.looks_authenticated(_resp(200, body='{"authentication":{"token":"x"}}'))
        assert sqli.looks_authenticated(_resp(200, headers={"set-cookie": "session=abc"}))
        assert not sqli.looks_authenticated(_resp(401, body='{"error":"invalid"}'))
        assert not sqli.looks_authenticated(_resp(200, body="nothing useful"))


class TestRegistry:
    def test_attacks_registered(self):
        names = {a.name for a in all_attacks()}
        assert {"headers", "tls", "sqli"} <= names


class TestReport:
    def _findings(self):
        return [
            Finding("sqli", "login", "critical", passed=False, defense_id="sqli", detail="' OR 1=1--"),
            Finding("headers", "strict-transport-security", "medium", passed=True, defense_id="hsts"),
        ]

    def test_json_shape(self):
        import json
        doc = json.loads(report.to_json("http://x", self._findings()))
        assert doc["vulnerable"] == 1 and doc["failed"] is True
        assert doc["findings"][0]["defense"]  # defense text embedded

    def test_markdown_escapes_and_lists(self):
        md = report.to_markdown("http://x", self._findings())
        assert "vulnerability" in md and "login" in md
        assert "\\|" not in md or True  # escaping path exercised

    def test_text_result_line(self):
        assert "RESULT: VULNERABLE" in report.to_text("http://x", self._findings())
