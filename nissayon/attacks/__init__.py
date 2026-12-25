"""Importing the package registers every attack. A new attack is one module
here, imported below for its @register side effect — nothing else changes."""
from ..attack import Attack, Finding, all_attacks, get, register  # noqa: F401
from . import (  # noqa: F401  (register on import)
    bac,
    headers,
    idor,
    open_redirect,
    sqli,
    ssrf,
    tls,
    xss,
)
