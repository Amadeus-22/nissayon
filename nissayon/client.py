"""A thin HTTP client for the attacks — standard library only, so the one real
dependency stays pytest. It returns a Response even on a 4xx/5xx (an attack
needs to read the 401 or 500), and never follows the body into anything it
executes; it only reads status, headers and text.
"""
from __future__ import annotations

import json as _json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass


@dataclass
class Response:
    status: int
    headers: dict[str, str]  # keys lowercased, for case-insensitive lookup
    body: str
    url: str

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")

    @property
    def json(self):
        try:
            return _json.loads(self.body)
        except ValueError:
            return None


class Target:
    """One authorized target. `base_url` is e.g. http://localhost:3000."""

    def __init__(self, base_url: str, timeout: float = 15.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        # Optional login config an attack needs to test auth (set by the fixture
        # or CLI): {"path", "user_field", "pass_field"}. None means "can't test".
        self.login: dict | None = None

    @property
    def host(self) -> str:
        return urllib.parse.urlparse(self.base_url).hostname or ""

    @property
    def port(self) -> int:
        u = urllib.parse.urlparse(self.base_url)
        return u.port or (443 if u.scheme == "https" else 80)

    @property
    def scheme(self) -> str:
        return urllib.parse.urlparse(self.base_url).scheme or "http"

    def _do(self, method: str, path: str, data: bytes | None, headers: dict) -> Response:
        url = self.base_url + (path if path.startswith("/") else "/" + path)
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            resp = urllib.request.urlopen(req, timeout=self.timeout)  # noqa: S310 (authorized target)
        except urllib.error.HTTPError as e:  # a 4xx/5xx is still a result to inspect
            body = e.read().decode("utf-8", "replace")
            return Response(e.code, {k.lower(): v for k, v in e.headers.items()}, body, url)
        with resp:
            body = resp.read().decode("utf-8", "replace")
            return Response(resp.status, {k.lower(): v for k, v in resp.headers.items()}, body, resp.url)

    def get(self, path: str = "/", headers: dict | None = None) -> Response:
        return self._do("GET", path, None, headers or {})

    def post_json(self, path: str, payload: dict, headers: dict | None = None) -> Response:
        body = _json.dumps(payload).encode("utf-8")
        h = {"Content-Type": "application/json", **(headers or {})}
        return self._do("POST", path, body, h)
