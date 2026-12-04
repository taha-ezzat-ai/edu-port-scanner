
"""Tests for the command-line interface."""

from edu_port_scanner.cli import main


def test_cli_refuses_a_public_ip(capsys):
    code = main(["--target", "8.8.8.8", "--ports", "80"])
    captured = capsys.readouterr()
    assert code == 2
    assert "Refusing to scan" in captured.err
    # The legal warning is printed to stdout before the error.
    assert "LEGAL WARNING" in captured.out


def test_cli_scans_loopback(capsys):
    # A high closed port on loopback should still produce a legal table.
    code = main(["--target", "127.0.0.1", "--ports", "65534", "--timeout", "0.4"])
    captured = capsys.readouterr()
    assert code == 0
    assert "LEGAL WARNING" in captured.out
    assert "65534" in captured.out
    assert "Target: 127.0.0.1" in captured.out
