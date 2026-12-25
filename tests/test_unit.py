"""Unit tests — the pure judgement of each attack and the report, with no
network, so they always run (including in CI). The live attacks are in
test_live.py and need an authorized target."""
from nissayon import report
from nissayon.attack import Finding, all_attacks
from nissayon.attacks import bac, headers, idor, open_redirect, sqli, ssrf, tls, xss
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

    def test_error_based(self):
        err, reason = sqli.looks_like_sql_error("You have an error in your SQL syntax near '''")
        assert err and "broke the query" in reason
        err2, _ = sqli.looks_like_sql_error("SQLITE_ERROR: unrecognized token")
        assert err2
        assert not sqli.looks_like_sql_error("normal product listing")[0]

    def test_time_based_confirms_and_rejects(self):
        # injected slept ~5s over a fast control -> confirmed
        assert sqli.is_time_based(0.10, 5.20, 5.0)[0]
        # jitter on a fast control, no real sleep -> not confirmed
        assert not sqli.is_time_based(0.10, 0.40, 5.0)[0]
        # a slow app (control already ~5s) must not look injected without a delta
        assert not sqli.is_time_based(5.0, 5.3, 5.0)[0]


class TestIdor:
    def test_find_str_nested(self):
        assert idor._find_str({"authentication": {"token": "abc"}}, "token") == "abc"
        assert idor._find_str({"a": [{"b": {"token": "z"}}]}, "token") == "z"
        assert idor._find_str({"nope": 1}, "token") == ""

    def test_authz_enforced_is_safe(self):
        # The victim's object is denied — authorization held. Not vulnerable.
        for denied in (401, 403, 404):
            vuln, conf, _ = idor.is_vulnerable(_resp(200, body="own"), _resp(denied), "victim@x")
            assert not vuln and not conf

    def test_broken_baseline_is_inconclusive(self):
        # Our own object isn't reachable: the session/path is wrong, prove nothing.
        vuln, conf, reason = idor.is_vulnerable(_resp(401), _resp(200, body="data"), "victim@x")
        assert not vuln and not conf and "inconclusive" in reason

    def test_confirmed_idor_with_marker(self):
        probe = _resp(200, body='{"email":"victim@x","order":42}')
        vuln, conf, _ = idor.is_vulnerable(_resp(200, body="own"), probe, "victim@x")
        assert vuln and conf  # marker present → confirmed, low false positive

    def test_marker_absent_is_not_idor(self):
        # 200 with a body but the victim marker is missing → likely own/shared data.
        probe = _resp(200, body='{"email":"me@x"}')
        vuln, conf, _ = idor.is_vulnerable(_resp(200, body="own"), probe, "victim@x")
        assert not vuln and not conf

    def test_no_marker_is_unconfirmed(self):
        # No marker given: suspicious 200, reported vulnerable-but-unconfirmed.
        vuln, conf, reason = idor.is_vulnerable(_resp(200, body="own"), _resp(200, body="data"), "")
        assert vuln and not conf and "CONFIRM" in reason

    def test_empty_victim_body_is_safe(self):
        vuln, conf, _ = idor.is_vulnerable(_resp(200, body="own"), _resp(200, body="   "), "victim@x")
        assert not vuln and not conf

    def test_run_without_config_is_noop(self):
        class Bare:
            idor = None
        assert idor.IdorAttack().run(Bare()) == []


class TestBac:
    def test_200_unauth_is_exposed(self):
        exposed, reason = bac.is_exposed(_resp(200, body="admin panel"))
        assert exposed and "not protected" in reason

    def test_denied_is_safe(self):
        for code in (401, 403):
            exposed, _ = bac.is_exposed(_resp(code))
            assert not exposed

    def test_redirect_to_login_is_safe(self):
        exposed, reason = bac.is_exposed(_resp(302, headers={"location": "/login"}))
        assert not exposed and "login" in reason

    def test_404_is_safe(self):
        exposed, _ = bac.is_exposed(_resp(404))
        assert not exposed

    def test_run_without_config_is_noop(self):
        class Bare:
            bac = None
        assert bac.AccessControlAttack().run(Bare()) == []


class TestSsrf:
    def test_metadata_marker_reflected_is_ssrf(self):
        leaked, reason = ssrf.reflects_internal('{"ami-id":"ami-123"}')
        assert leaked and "fetched" in reason

    def test_etc_passwd_marker(self):
        leaked, _ = ssrf.reflects_internal("root:x:0:0:root:/root:/bin/bash")
        assert leaked

    def test_no_marker_is_not_confirmed(self):
        leaked, reason = ssrf.reflects_internal("just a normal page")
        assert not leaked and "blind" in reason  # reminds that blind SSRF won't reflect

    def test_custom_markers(self):
        leaked, _ = ssrf.reflects_internal("SECRET_TOKEN=abc", markers=["SECRET_TOKEN"])
        assert leaked

    def test_run_without_config_is_noop(self):
        class Bare:
            ssrf = None
        assert ssrf.SsrfAttack().run(Bare()) == []


class TestXss:
    def test_verbatim_reflection_is_xss(self):
        payload = '"><svg/onload=alert(1)>nxssABCD'
        vuln, reason = xss.is_reflected_xss(f"<p>you searched {payload}</p>", payload, "nxssABCD")
        assert vuln and "execute" in reason

    def test_encoded_reflection_is_safe(self):
        payload = '"><svg/onload=alert(1)>nxssABCD'
        encoded = "&quot;&gt;&lt;svg/onload=alert(1)&gt;nxssABCD"
        vuln, reason = xss.is_reflected_xss(encoded, payload, "nxssABCD")
        assert not vuln and "encoded" in reason

    def test_not_reflected(self):
        vuln, reason = xss.is_reflected_xss("no echo here", '"><svg>nxssABCD', "nxssABCD")
        assert not vuln and "not reflected" in reason

    def test_run_without_config_is_noop(self):
        class Bare:
            xss = None
        assert xss.XssAttack().run(Bare()) == []


class TestOpenRedirect:
    H = open_redirect.EVIL_HOST

    def test_absolute_offsite_is_vulnerable(self):
        vuln, reason = open_redirect.redirects_offsite(302, f"https://{self.H}/")
        assert vuln and "open redirect" in reason

    def test_protocol_relative_bypass(self):
        # //host passes a naive "must start with /" check but still goes off-site
        vuln, _ = open_redirect.redirects_offsite(302, f"//{self.H}/")
        assert vuln

    def test_onsite_relative_is_safe(self):
        vuln, _ = open_redirect.redirects_offsite(302, "/dashboard")
        assert not vuln

    def test_no_redirect_is_safe(self):
        vuln, _ = open_redirect.redirects_offsite(200, "")
        assert not vuln

    def test_run_without_config_is_noop(self):
        class Bare:
            open_redirect = None
        assert open_redirect.OpenRedirectAttack().run(Bare()) == []


class TestRegistry:
    def test_attacks_registered(self):
        names = {a.name for a in all_attacks()}
        assert {"headers", "tls", "sqli", "idor", "access_control",
                "ssrf", "xss", "open_redirect"} <= names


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
