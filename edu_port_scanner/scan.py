
"""TCP connect scan against one allowed host.

A "connect scan" tries a normal TCP handshake (the same kind of connection
a web browser starts). Then we close the socket.

Possible outcomes for one port:

- open: the host answered the handshake (or at least accepted the connect).
- closed: the host replied "connection refused".
- filtered_or_timeout: nothing useful came back before our timeout.
  It might be a firewall, or the host might just be slow. We cannot be sure.

We do not implement SYN (half-open) scans, UDP scans, or any evasion
feature. Those belong in professional tools such as Nmap, and they are
easier to misuse.
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Iterable, List, Sequence

from .allowlist import require_allowed


@dataclass(frozen=True)
class PortResult:
    """The outcome of one TCP connect attempt."""

    host: str
    port: int
    state: str  # "open", "closed", or "filtered_or_timeout"
    # A short banner, if we asked for one and the service sent data quickly.
    banner: str | None = None
    error: str | None = None


# A small default list, named so a beginner can recognise common services.
DEFAULT_PORTS = (22, 80, 443, 3306, 8080)


def _read_banner(sock: socket.socket, limit: int = 80) -> str | None:
    """Try to read a short greeting. Many services do not send one."""
    try:
        # A very short timeout so we do not hang on a silent open port.
        sock.settimeout(0.4)
        data = sock.recv(limit)
    except OSError:
        return None
    if not data:
        return None
    # Replace non-text bytes so the report stays readable.
    text = data.decode("utf-8", errors="replace").strip()
    return text or None


def scan_port(
    host: str,
    port: int,
    timeout: float = 0.6,
    read_banner: bool = False,
) -> PortResult:
    """Try one TCP connection and return a PortResult."""
    # AF_UNSPEC lets the OS pick IPv4 or IPv6 (useful for localhost / ::1).
    # We still create the socket ourselves after getaddrinfo so the logic
    # stays visible in one place.
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return PortResult(host, port, "filtered_or_timeout", error=str(exc))

    last_error = None
    for family, socktype, proto, _canon, address in infos:
        sock = socket.socket(family, socktype, proto)
        try:
            sock.settimeout(timeout)
            # connect() does the full handshake, or fails.
            sock.connect(address)
            banner = _read_banner(sock) if read_banner else None
            return PortResult(host, port, "open", banner=banner)
        except ConnectionRefusedError:
            # The host is there and said "no" — this port is closed.
            return PortResult(host, port, "closed")
        except socket.timeout as exc:
            last_error = str(exc)
            # Try the next resolved address, if any (for example IPv6 then IPv4).
            continue
        except OSError as exc:
            last_error = str(exc)
            continue
        finally:
            sock.close()

    return PortResult(
        host,
        port,
        "filtered_or_timeout",
        error=last_error,
    )


def scan_host(
    host: str,
    ports: Sequence[int],
    timeout: float = 0.6,
    workers: int = 8,
    read_banner: bool = False,
    extra_allowed: Iterable[str] | None = None,
) -> List[PortResult]:
    """Scan many ports on one host, after the allow-list check.

    The allow-list is checked here, so even if someone imports this
    function from another file, the safety rule still applies.
    """
    safe_host = require_allowed(host, extra=extra_allowed)
    unique_ports = []
    seen = set()
    for port in ports:
        if port in seen:
            continue
        if not (1 <= int(port) <= 65535):
            raise ValueError(f"Port {port} is not in the range 1–65535.")
        seen.add(port)
        unique_ports.append(int(port))

    results: List[PortResult] = []
    # A small thread pool makes the scan faster, with a modest worker cap.
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        future_map = {
            pool.submit(scan_port, safe_host, port, timeout, read_banner): port
            for port in unique_ports
        }
        for future in as_completed(future_map):
            results.append(future.result())
    # Sort by port number so the table is easy to read.
    results.sort(key=lambda item: item.port)
    return results
