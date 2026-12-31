"""Privacy-preserving threat intelligence IP filtering."""

from ipaddress import IPv6Address, ip_address


def normalize_public_ip(value: str | None) -> str | None:
    """Return an eligible public IP address or None."""

    if not isinstance(value, str) or "%" in value:
        return None

    try:
        address = ip_address(value.strip())
    except ValueError:
        return None

    if isinstance(address, IPv6Address):
        if address.ipv4_mapped is not None:
            address = address.ipv4_mapped

    if (
        not address.is_global
        or address.is_multicast
        or address.is_reserved
        or address.is_loopback
        or address.is_link_local
        or address.is_unspecified
    ):
        return None

    return str(address)
