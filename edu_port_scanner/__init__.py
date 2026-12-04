
"""Educational TCP connect scanner for loopback / allow-listed hosts only."""

from .allowlist import is_allowed, AllowlistError
from .scan import PortResult, scan_host

__all__ = ["is_allowed", "AllowlistError", "PortResult", "scan_host"]
