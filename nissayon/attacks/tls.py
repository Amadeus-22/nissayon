"""Attack: the TLS the target negotiates. Applies only to an HTTPS target; a
plain-HTTP lab (e.g. Juice Shop on localhost) yields no TLS finding. The version
judgement (`is_modern`) is pure; `run` does the handshake."""
from __future__ import annotations

import socket
import ssl

from ..attack import Attack, Finding, register

# ssl.version() returns strings like "TLSv1.3"; higher is better.
_ORDER = {"SSLv3": 0, "TLSv1": 1, "TLSv1.1": 2, "TLSv1.2": 3, "TLSv1.3": 4}
_FLOOR = _ORDER["TLSv1.2"]


def is_modern(version: str) -> bool:
    """True when the negotiated version is TLS 1.2 or newer."""
    return _ORDER.get(version, 0) >= _FLOOR


@register
class TlsAttack(Attack):
    name = "tls"

    def run(self, target) -> list[Finding]:
        if target.scheme != "https":
            return []  # nothing to test; HTTP exposure is the headers attack's job
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((target.host, target.port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=target.host) as ss:
                    version = ss.version() or ""
        except OSError as e:
            return [Finding("tls", "protocol", "high", passed=False,
                            defense_id="weak_tls", detail=f"TLS handshake failed: {e}")]
        return [Finding("tls", "protocol", "high", passed=is_modern(version),
                        defense_id="weak_tls", detail=version)]
