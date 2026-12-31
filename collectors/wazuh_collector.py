"""Replay normalized Wazuh telemetry into SentinelSOC."""

import argparse
import json
from pathlib import Path

import httpx

from collectors.credential_files import read_key
from collectors.telemetry_transport import (
    SubmissionError,
    submit_event,
)
from collectors.wazuh_normalizer import normalize_wazuh_event

MAX_LINE_BYTES = 262144


def iter_events(path: Path):
    """Read bounded JSON Lines telemetry."""

    with path.open("rb") as file:
        line_number = 0

        while line := file.readline(MAX_LINE_BYTES + 1):
            line_number += 1

            if len(line) > MAX_LINE_BYTES:
                raise ValueError("Telemetry line too large")

            if not line.strip():
                continue

            try:
                document = json.loads(line)

                if not isinstance(document, dict):
                    raise ValueError("Invalid document")

                event = normalize_wazuh_event(document)

            except (ValueError, TypeError, AttributeError):
                raise ValueError(
                    f"Invalid telemetry at line {line_number}"
                ) from None

            if event is not None:
                yield event


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="SentinelSOC Wazuh replay collector",
    )

    parser.add_argument("input_file", type=Path)
    parser.add_argument(
        "--key-file",
        default="wazuh-sample.key",
    )
    parser.add_argument("--dry-run", action="store_true")

    args = parser.parse_args(argv)
    accepted = 0

    try:
        if args.dry_run:
            accepted = sum(
                1 for _ in iter_events(args.input_file)
            )

            print(f"Normalized events: {accepted}")
            return 0 if accepted else 1

        key = read_key(args.key_file)

        with httpx.Client(
            timeout=10.0,
            trust_env=False,
            follow_redirects=False,
        ) as client:
            for event in iter_events(args.input_file):
                identifier = submit_event(
                    client,
                    event.model_dump(mode="json"),
                    key,
                )

                accepted += 1
                print(f"Accepted event: {identifier}")

        print(f"Accepted events: {accepted}")
        return 0 if accepted else 1

    except (OSError, ValueError, SubmissionError):
        print("Wazuh replay failed.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
