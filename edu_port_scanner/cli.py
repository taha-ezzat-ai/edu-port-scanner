
"""Command-line entry point for the educational port scanner."""

from __future__ import annotations

import argparse
import sys

from .allowlist import AllowlistError
from .scan import DEFAULT_PORTS, scan_host

# Printed before every run so the warning is hard to miss.
LEGAL_WARNING = """
LEGAL WARNING
-------------
This is an educational TCP connect scanner. By default it only targets
loopback (127.0.0.1, ::1, localhost) — that is, this computer.

Scanning any host you do not own, or do not have written permission to
test, can be illegal. Do not scan your university, an ISP, a neighbour,
a company, or a random address on the internet.

This tool is a learning aid. Nmap is the professional scanner.
""".strip()


def parse_ports(text: str) -> list[int]:
    """Split a string such as '22,80,8080' into a list of integers."""
    ports: list[int] = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        ports.append(int(part))
    if not ports:
        raise ValueError("No ports were given.")
    return ports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Educational TCP connect scanner (loopback / allow-list only).",
    )
    parser.add_argument(
        "--target",
        default="127.0.0.1",
        help="Host to scan (default: 127.0.0.1). Must be allow-listed.",
    )
    parser.add_argument(
        "--ports",
        default=",".join(str(p) for p in DEFAULT_PORTS),
        help="Comma-separated TCP ports (default: 22,80,443,3306,8080).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=0.6,
        help="Seconds to wait for each connect (default: 0.6).",
    )
    parser.add_argument(
        "--banner",
        action="store_true",
        help="Try to read a short banner from open ports. No exploit payloads.",
    )
    parser.add_argument(
        "--allow-host",
        action="append",
        default=[],
        help=(
            "Allow one extra hostname or IP that you own (a lab VM). "
            "You may repeat the flag. Use this only with written permission "
            "for machines you control."
        ),
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=8,
        help="How many ports to try at once (default: 8).",
    )
    return parser


def format_table(results) -> str:
    """Build a simple aligned table."""
    lines = [
        f"{'PORT':<8}{'STATE':<22}{'BANNER'}",
        f"{'----':<8}{'-----':<22}{'------'}",
    ]
    for item in results:
        banner = item.banner or ""
        # Keep the banner short so the table stays readable.
        if len(banner) > 50:
            banner = banner[:47] + "..."
        lines.append(f"{item.port:<8}{item.state:<22}{banner}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    print(LEGAL_WARNING)
    print()

    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"Could not parse --ports: {exc}", file=sys.stderr)
        return 1

    try:
        results = scan_host(
            args.target,
            ports,
            timeout=args.timeout,
            workers=args.workers,
            read_banner=args.banner,
            extra_allowed=args.allow_host,
        )
    except AllowlistError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    print(f"Target: {args.target}")
    print(format_table(results))
    return 0
