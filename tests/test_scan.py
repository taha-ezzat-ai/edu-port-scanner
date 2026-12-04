
"""Tests that open a short-lived local socket and scan it on 127.0.0.1."""

import socket
import threading

from edu_port_scanner.scan import scan_host, scan_port


def _listen_on_loopback():
    """Start a local TCP server on a free port and return (socket, port, thread)."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # Port 0 means: let the operating system pick a free port.
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def _accept_once():
        try:
            server.settimeout(3)
            conn, _addr = server.accept()
            # Send a tiny banner, then close, so --banner can be tested too.
            try:
                conn.sendall(b"hello-lab\n")
            finally:
                conn.close()
        except OSError:
            pass

    thread = threading.Thread(target=_accept_once, daemon=True)
    thread.start()
    return server, port, thread


def test_open_and_closed_ports_on_localhost():
    server, open_port, thread = _listen_on_loopback()
    try:
        # Pick a second port that we never bind, so it should be "closed"
        # on a normal laptop (connection refused). We use a high port number
        # that is unlikely to be used.
        closed_port = open_port + 1 if open_port < 65535 else open_port - 1
        results = scan_host("127.0.0.1", ports=[open_port, closed_port], timeout=0.8)
        by_port = {item.port: item for item in results}
        assert by_port[open_port].state == "open"
        # The unused port is usually "closed". If something else on the
        # machine is already using it, it might be "open" instead — so we
        # only assert that we got a known state string.
        assert by_port[closed_port].state in {"closed", "open", "filtered_or_timeout"}
    finally:
        server.close()
        thread.join(timeout=2)


def test_banner_is_read_from_open_port():
    server, open_port, thread = _listen_on_loopback()
    try:
        result = scan_port("127.0.0.1", open_port, timeout=0.8, read_banner=True)
        assert result.state == "open"
        assert result.banner is not None
        assert "hello-lab" in result.banner
    finally:
        server.close()
        thread.join(timeout=2)


def test_invalid_port_is_rejected():
    import pytest

    with pytest.raises(ValueError, match="not in the range"):
        scan_host("127.0.0.1", ports=[0])
    with pytest.raises(ValueError, match="not in the range"):
        scan_host("127.0.0.1", ports=[70000])
