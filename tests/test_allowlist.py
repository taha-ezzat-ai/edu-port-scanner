
"""Tests for the allow-list: the most important safety rule in this project."""

import pytest

from edu_port_scanner.allowlist import AllowlistError, is_allowed, require_allowed
from edu_port_scanner.scan import scan_host


def test_loopback_names_and_addresses_are_allowed():
    assert is_allowed("127.0.0.1")
    assert is_allowed("localhost")
    assert is_allowed("LOCALHOST")  # names are compared case-insensitively
    assert is_allowed("::1")
    # Any IPv4 loopback address (127.0.0.0/8) is still this computer.
    assert is_allowed("127.0.0.2")


def test_public_and_lan_addresses_are_rejected_by_default():
    assert not is_allowed("8.8.8.8")
    assert not is_allowed("1.1.1.1")
    assert not is_allowed("192.168.1.1")
    assert not is_allowed("10.0.0.1")
    assert not is_allowed("example.com")
    assert not is_allowed("")


def test_require_allowed_explains_the_refusal():
    with pytest.raises(AllowlistError, match="Refusing to scan"):
        require_allowed("8.8.8.8")


def test_scan_host_refuses_before_opening_a_socket():
    """scan_host must reject a public IP even if someone imports the function."""
    with pytest.raises(AllowlistError, match="Refusing to scan"):
        scan_host("8.8.8.8", ports=[80])


def test_extra_allow_host_is_opt_in():
    """A lab hostname is allowed only when the caller lists it explicitly."""
    assert not is_allowed("lab-vm.local")
    assert is_allowed("lab-vm.local", extra=["lab-vm.local"])
