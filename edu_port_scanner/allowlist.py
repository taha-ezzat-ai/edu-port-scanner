
"""Refuse to scan any host that is not on the allow-list.

The default allow-list is loopback only: 127.0.0.1, ::1, and the name
"localhost". This is the most important safety feature in the project.

Scanning a computer you do not own, or do not have written permission
to test, can be illegal. The allow-list exists to make the safe default
hard to skip by accident.
"""

from __future__ import annotations

import ipaddress
from typing import Iterable, Set

# Default hosts a student can always scan: their own loopback interface.
DEFAULT_ALLOWED = ("127.0.0.1", "::1", "localhost")


class AllowlistError(ValueError):
    """Raised when the user asks to scan a host that is not allowed."""


def _normalize(value: str) -> str:
    """Trim spaces and lowercase hostnames. Keep IPv6 addresses readable."""
    text = value.strip()
    if not text:
        return text
    # Hostnames are case-insensitive. IP addresses are easier to compare
    # when we also strip spaces. We lower everything for a simple match.
    return text.lower()


def allowed_set(extra: Iterable[str] | None = None) -> Set[str]:
    """Build the set of allowed host strings (always includes loopback)."""
    allowed = {_normalize(item) for item in DEFAULT_ALLOWED}
    if extra:
        for item in extra:
            if item.strip():
                allowed.add(_normalize(item))
    return allowed


def is_loopback_address(host: str) -> bool:
    """Return True if host is a loopback IP, such as 127.0.0.1 or ::1."""
    try:
        return ipaddress.ip_address(host.strip()).is_loopback
    except ValueError:
        # "localhost" is not an IP string, so ip_address() raises ValueError.
        return False


def is_allowed(host: str, extra: Iterable[str] | None = None) -> bool:
    """Return True if this host may be scanned."""
    name = _normalize(host)
    if not name:
        return False
    # Any address in 127.0.0.0/8 or ::1 is loopback, even if it is not
    # written exactly as 127.0.0.1 (for example 127.0.0.2).
    if is_loopback_address(name):
        return True
    return name in allowed_set(extra)


def require_allowed(host: str, extra: Iterable[str] | None = None) -> str:
    """Return the trimmed host, or raise AllowlistError."""
    name = host.strip()
    if is_allowed(name, extra=extra):
        return name
    raise AllowlistError(
        f"Refusing to scan {host!r}. This educational scanner only allows "
        "loopback (127.0.0.1, ::1, localhost) unless you pass a careful "
        "--allow-host value for a lab machine you own. Do not scan "
        "university systems, ISPs, or random addresses."
    )
