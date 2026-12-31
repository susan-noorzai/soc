"""Collect SSH authentication events from the SentinelSOC Linux lab."""

import ipaddress
import logging
import re
import subprocess
from datetime import datetime, timezone

import httpx

CONTAINER = "sentinelsoc-linux-lab"
API_URL = "http://127.0.0.1:8000/api/v1/events/analyze"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)

logger = logging.getLogger(__name__)

PATTERNS = [
    (
        "auth_failure",
        re.compile(
            r"Failed \S+ for (?:invalid user )?"
            r"(?P<username>\S+) from (?P<ip>\S+)"
        ),
    ),
    (
        "auth_failure",
        re.compile(
            r"Invalid user (?P<username>\S+) "
            r"from (?P<ip>\S+)"
        ),
    ),
    (
        "auth_success",
        re.compile(
            r"Accepted \S+ for (?P<username>\S+) "
            r"from (?P<ip>\S+)"
        ),
    ),
]


def extract_timestamp(line: str) -> str | None:
    """Extract the original Docker log timestamp."""
    parts = line.split(maxsplit=1)
    if not parts:
        return None

    try:
        timestamp = datetime.fromisoformat(
            parts[0].replace("Z", "+00:00")
        )
    except ValueError:
        return None

    if timestamp.tzinfo is None:
        return None

    return timestamp.astimezone(timezone.utc).isoformat()


def parse_ssh_log(line: str) -> dict | None:
    """Convert an SSH log into a structured security event."""

    for event_type, pattern in PATTERNS:
        match = pattern.search(line)

        if match:
            source_ip = match.group("ip")

            try:
                ipaddress.ip_address(source_ip)
            except ValueError:
                return None

            event = {
                "source": "linux-auth",
                "hostname": "ubuntu-lab",
                "event_type": event_type,
                "source_ip": source_ip,
                "username": match.group("username"),
                "message": line.strip(),
            }

            timestamp = extract_timestamp(line)
            if timestamp is not None:
                event["timestamp"] = timestamp

            return event

    return None


def collect() -> None:
    """Monitor new SSH logs and submit recognized events."""

    command = [
        "docker",
        "logs",
        "--follow",
        "--tail",
        "0",
        "--timestamps",
        CONTAINER,
    ]

    logger.info("Starting SentinelSOC SSH collector")

    with subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    ) as process:
        try:
            with httpx.Client(timeout=10.0) as client:
                for line in process.stdout:
                    event = parse_ssh_log(line)

                    if event is None:
                        continue

                    try:
                        response = client.post(
                            API_URL,
                            json=event,
                        )
                        response.raise_for_status()
                        result = response.json()

                        logger.info(
                            "Event=%s User=%s IP=%s "
                            "Severity=%s Risk=%s",
                            event["event_type"],
                            event["username"],
                            event["source_ip"],
                            result.get("severity"),
                            result.get("risk_score"),
                        )

                    except httpx.HTTPError as error:
                        logger.error(
                            "Event submission failed: %s",
                            error,
                        )

        except KeyboardInterrupt:
            logger.info("Collector stopped")

        finally:
            if process.poll() is None:
                process.terminate()
                process.wait()


if __name__ == "__main__":
    collect()
