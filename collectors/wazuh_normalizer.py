"""Normalize Wazuh 5 authentication telemetry."""

import json
from datetime import UTC, datetime
from pathlib import PurePosixPath, PureWindowsPath
from uuid import NAMESPACE_URL, UUID, uuid5

from backend.schemas.security_event import EventType, SecurityEvent


def normalize_file_change(data: dict) -> SecurityEvent | None:
    """Convert Wazuh file integrity telemetry."""

    event = data["event"]
    action = event.get("action")

    if action not in {"created", "modified", "deleted"}:
        return None

    wazuh = data["wazuh"]
    original_id = UUID(wazuh["event"]["id"])
    hostname = wazuh["agent"]["name"].strip().lower()

    path = data["file"]["path"]

    if not (
        PurePosixPath(path).is_absolute()
        or PureWindowsPath(path).is_absolute()
    ):
        raise ValueError("Absolute file path required")

    timestamp_value = event.get("created") or event.get("start")

    if timestamp_value is None:
        timestamp_value = data["@timestamp"]

    timestamp = datetime.fromisoformat(
        timestamp_value.replace("Z", "+00:00")
    )

    if timestamp.tzinfo is None:
        raise ValueError("Timezone required")

    username = data.get("user", {}).get("name")

    return SecurityEvent(
        event_id=uuid5(
            NAMESPACE_URL,
            f"sentinelsoc:wazuh-v5:{original_id}",
        ),
        timestamp=timestamp.astimezone(UTC),
        source="wazuh",
        hostname=hostname,
        event_type=EventType.FILE_CHANGE,
        username=username,
        message=f"Wazuh file {action}: {json.dumps(path)}",
    )


def normalize_wazuh_event(document: dict) -> SecurityEvent | None:
    """Convert a normalized Wazuh authentication event."""

    index = document.get("_index")

    if not isinstance(index, str):
        raise ValueError("Missing Wazuh index")

    if not index.removeprefix(".ds-").startswith(
        "wazuh-events-v5-"
    ):
        return None

    try:
        data = document["_source"]
        event = data["event"]

        integration = data["wazuh"].get("integration", {})

        if integration.get("name") == "wazuh-fim":
            return normalize_file_change(data)

        categories = event.get("category", [])

        if isinstance(categories, str):
            categories = [categories]

        if "authentication" not in categories:
            return None

        outcome = event.get("outcome")

        event_type = {
            "success": EventType.AUTH_SUCCESS,
            "failure": EventType.AUTH_FAILURE,
        }.get(outcome)

        if event_type is None:
            return None

        wazuh = data["wazuh"]

        original_id = UUID(wazuh["event"]["id"])
        hostname = wazuh["agent"]["name"].strip().lower()

        timestamp = datetime.fromisoformat(
            event.get("start", data["@timestamp"]).replace(
                "Z", "+00:00"
            )
        )

        if timestamp.tzinfo is None:
            raise ValueError("Timezone required")

        username = data["user"]["name"].strip()
        source_ip = data["source"]["ip"]

        if not username or not source_ip:
            raise ValueError("Missing authentication metadata")

        return SecurityEvent(
            event_id=uuid5(
                NAMESPACE_URL,
                f"sentinelsoc:wazuh-v5:{original_id}",
            ),
            timestamp=timestamp.astimezone(UTC),
            source="wazuh",
            hostname=hostname,
            event_type=event_type,
            source_ip=source_ip,
            username=username,
            message=f"Wazuh authentication event: {outcome}",
        )

    except (KeyError, TypeError, ValueError, AttributeError):
        raise ValueError("Invalid Wazuh authentication event") from None
