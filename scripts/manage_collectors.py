"""Local administration of scoped collector identities."""

import argparse
from uuid import UUID

from sqlalchemy.exc import SQLAlchemyError

from backend.core.collector_security import CollectorCredentialError
from backend.services.collector_credentials import (
    CollectorCredentialService,
)
from collectors.credential_files import write_key
from database.connection import SessionLocal


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Manage SentinelSOC collector credentials",
    )

    commands = parser.add_subparsers(
        dest="action",
        required=True,
    )

    for action in ("issue-ssh", "issue-wazuh"):
        issue = commands.add_parser(action)
        issue.add_argument("--name", required=True)
        issue.add_argument("--hostname", required=True)
        issue.add_argument("--days", type=int, default=30)
        issue.add_argument("--key-file", required=True)

    rotate = commands.add_parser("rotate")
    rotate.add_argument("collector_id", type=UUID)
    rotate.add_argument("--days", type=int, default=30)
    rotate.add_argument("--key-file", required=True)

    revoke = commands.add_parser("revoke")
    revoke.add_argument("collector_id", type=UUID)

    args = parser.parse_args(argv)

    try:
        with SessionLocal() as session:
            service = CollectorCredentialService(session)

            if args.action == "revoke":
                service.revoke(args.collector_id)
                session.commit()

                print("Collector credential revoked.")
                return 0

            if args.action in {"issue-ssh", "issue-wazuh"}:
                issue = (
                    service.issue_ssh
                    if args.action == "issue-ssh"
                    else service.issue_wazuh
                )

                material = issue(
                    name=args.name,
                    hostname=args.hostname,
                    valid_days=args.days,
                )
            else:
                material = service.rotate(
                    args.collector_id,
                    valid_days=args.days,
                )

            path = write_key(
                args.key_file,
                material.key,
            )

            try:
                session.commit()
            except SQLAlchemyError:
                print("Database commit could not be confirmed.")
                print("The private credential file was preserved.")
                return 1

            print("Collector credential saved successfully.")
            print(f"Collector ID: {material.collector_id}")
            print(f"Credential file: {path.name}")

            return 0

    except FileExistsError:
        print("Credential file already exists. No overwrite performed.")
        return 1

    except (
        CollectorCredentialError,
        ValueError,
        OSError,
        SQLAlchemyError,
    ):
        print("Collector operation failed. Check local configuration.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
