import argparse
import json

from database.connection import SessionLocal
from response.phase21.incidents import sync_recent_alerts
from response.phase21.lab import setup_lab
from response.phase21.worker import (
    execute,
    local_actor,
    reconcile,
    rollback,
)


def main():
    parser = argparse.ArgumentParser(description="SentinelSOC incident response engine")

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    sync = commands.add_parser("sync")
    sync.add_argument("--hours", type=int, default=24)

    commands.add_parser("setup-lab")

    for name in ["execute", "rollback"]:
        command = commands.add_parser(name)

        command.add_argument("action_id", type=int)

        command.add_argument(
            "--allow-lab-containment",
            action="store_true",
        )

    recovery = commands.add_parser("reconcile")

    recovery.add_argument("action_id", type=int)

    recovery.add_argument(
        "--confirm-worker-stopped",
        action="store_true",
    )

    args = parser.parse_args()

    if args.command == "sync":
        with SessionLocal.begin() as session:
            result = sync_recent_alerts(
                session,
                local_actor(),
                hours=args.hours,
            )

    elif args.command == "setup-lab":
        target, attached = setup_lab()

        result = {
            "target": target,
            "network_attached": attached,
        }

    elif args.command == "execute":
        result = execute(
            args.action_id,
            args.allow_lab_containment,
        )

    elif args.command == "rollback":
        result = rollback(
            args.action_id,
            args.allow_lab_containment,
        )

    else:
        result = reconcile(
            args.action_id,
            args.confirm_worker_stopped,
        )

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
