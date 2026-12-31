"""Threat intelligence IP privacy tests."""

import pytest

from backend.threat_intelligence.ip_policy import normalize_public_ip


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "192.168.1.10",
        "10.0.0.1",
        "172.16.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "192.0.2.10",
        "224.0.0.1",
        "0.0.0.0",
        "::1",
        "::",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "invalid-ip",
        None,
    ],
)
def test_ineligible_address(address):
    assert normalize_public_ip(address) is None


@pytest.mark.parametrize(
    "address",
    [
        "8.8.8.8",
        "1.1.1.1",
        "2606:4700:4700::1111",
    ],
)
def test_public_address(address):
    assert normalize_public_ip(address) == address


def test_mapped_public_ipv4():
    assert normalize_public_ip("::ffff:8.8.8.8") == "8.8.8.8"
