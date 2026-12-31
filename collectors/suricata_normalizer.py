"""Normalize Suricata EVE JSON network alerts."""

import json
from datetime import UTC, datetime
from ipaddress import ip_address
from uuid import NAMESPACE_URL, uuid5

from backend.schemas.security_event import EventType, SecurityEvent


def normalize_suricata_event(
    document: dict,
    hostname: str,
) -> SecurityEvent | None:
    """Convert a network alert into a SentinelSOC event."""

    if not isinstance(document, dict):
        raise ValueError("Invalid Suricata document")

    if document.get("event_type") != "alert":
        return None

    try:
        hostname = hostname.strip().lower()

        timestamp = datetime.fromisoformat(
            document["timestamp"]
        )

        if timestamp.tzinfo is None:
            raise ValueError("Timezone required")

        timestamp = timestamp.astimezone(UTC)

        source_ip = document["src_ip"]
        destination_ip = document["dest_ip"]

        if not isinstance(source_ip, str):
            raise ValueError("Invalid source IP")

        if not isinstance(destination_ip, str):
            raise ValueError("Invalid destination IP")

        source_ip = str(ip_address(source_ip))
        destination_ip = str(ip_address(destination_ip))

        alert = document["alert"]
        signature_id = alert["signature_id"]
        signature = alert["signature"].strip()

        if type(signature_id) is not int or signature_id <= 0:
            raise ValueError("Invalid signature identifier")

        if not signature or len(signature) > 1024:
            raise ValueError("Invalid signature")

        identity = {
            "hostname": hostname,
            "timestamp": timestamp.isoformat(),
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "signature_id": signature_id,
        }

        for field in (
            "flow_id",
            "pcap_cnt",
            "tx_id",
            "src_port",
            "dest_port",
        ):
            value = document.get(field)

            if value is None:
                continue

            if type(value) is not int or value < 0:
                raise ValueError("Invalid numeric field")

            if field.endswith("_port") and value > 65535:
                raise ValueError("Invalid network port")

            identity[field] = value

        canonical = json.dumps(
            identity,
            sort_keys=True,
            separators=(",", ":"),
        )

        event_id = uuid5(
            NAMESPACE_URL,
            f"sentinelsoc:suricata:{canonical}",
        )

        return SecurityEvent(
            event_id=event_id,
            timestamp=timestamp,
            source="suricata",
            hostname=hostname,
            event_type=EventType.NETWORK_ALERT,
            source_ip=source_ip,
            destination_ip=destination_ip,
            message=f"Suricata SID {signature_id}: {signature}",
        )

    except (KeyError, TypeError, AttributeError, ValueError):
        raise ValueError("Invalid Suricata alert") from None
