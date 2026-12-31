"""Collect SSH authentication events from the SentinelSOC Linux lab."""

import argparse
import ipaddress
import logging
import re
import subprocess
from datetime import datetime, timezone
from uuid import NAMESPACE_URL, uuid5

import httpx

from collectors.credential_files import read_key
from collectors.telemetry_transport import (
    SubmissionError,
    submit_event,
)

CONTAINER = "sentinelsoc-linux-lab"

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


def prepare_event(line: str) -> dict | None:
    event = parse_ssh_log(line)

    if event is None or "timestamp" not in event:
        return None

    event["event_id"] = str(
        uuid5(
            NAMESPACE_URL,
            f"sentinelsoc:{CONTAINER}:{line.strip()}",
        )
    )

    return event


def collect(
    key_file="ssh-lab.key",
    once=False,
    tail=0,
) -> int:
    key = read_key(key_file)

    command = ["docker", "logs"]

    if not once:
        command.append("--follow")

    command.extend([
        "--tail",
        str(tail),
        "--timestamps",
        CONTAINER,
    ])

    accepted = 0

    logger.info("Starting authenticated SSH collector")

    with subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    ) as process:
        try:
            if process.stdout is None:
                return 1

            with httpx.Client(
                timeout=10.0,
                trust_env=False,
                follow_redirects=False,
            ) as client:
                for line in process.stdout:
                    event = prepare_event(line)

                    if event is None:
                        continue

                    try:
                        identifier = submit_event(
                            client, event, key
                        )

                        accepted += 1

                        logger.info(
                            "Accepted event %s",
                            identifier,
                        )

                    except SubmissionError as error:
                        logger.error(
                            "Submission failed; status=%s",
                            error.status_code,
                        )
                        return 1

            if process.wait() != 0:
                logger.error("Docker log collection failed")
                return 1

        except KeyboardInterrupt:
            logger.info("Collector stopped")
            return 0

        finally:
            if process.poll() is None:
                process.terminate()

                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()

    logger.info("Accepted events: %s", accepted)

    return 0 if once and accepted else 1


def main() -> int:
    parser = argparse.ArgumentParser(
        description="SentinelSOC SSH collector"
    )

    parser.add_argument(
        "--key-file",
        default="ssh-lab.key",
    )
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--tail", type=int)

    args = parser.parse_args()

    tail = args.tail

    if tail is None:
        tail = 100 if args.once else 0

    if not 0 <= tail <= 1000:
        parser.error("Tail must be between 0 and 1000")

    try:
        return collect(
            key_file=args.key_file,
            once=args.once,
            tail=tail,
        )

    except (OSError, ValueError):
        logger.error("Collector configuration or startup failed")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
