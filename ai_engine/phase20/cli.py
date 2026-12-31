import argparse
import json
from pathlib import Path

from ai_engine.phase20.features import build_windows
from ai_engine.phase20.inference import score_windows
from ai_engine.phase20.model import train_models
from ai_engine.phase20.storage import (
    read_recent_events,
    save_assessments,
)
from database.connection import SessionLocal

REPORT_PATH = Path("docs/testing/phase20-ml-evaluation.json")


def train():
    bundle = train_models()

    REPORT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    REPORT_PATH.write_text(
        json.dumps(
            bundle.report,
            indent=2,
            allow_nan=False,
        )
        + "\n"
    )

    print(json.dumps(bundle.report, indent=2))
    print("Evaluation saved:", REPORT_PATH)


def score(hours):
    bundle = train_models()

    with SessionLocal() as session:
        events = read_recent_events(session, hours=hours)

    print("Security events loaded:", len(events))

    windows = build_windows(events)

    if windows.empty:
        print("No completed security activity windows found")
        return

    assessments = score_windows(bundle, windows)

    with SessionLocal.begin() as session:
        saved = save_assessments(session, assessments)

    anomalies = [item for item in assessments if item["is_anomaly"]]

    print("Model:", bundle.model_id[:12])
    print("Training source: synthetic laboratory data")
    print("Windows analyzed:", len(windows))
    print("ML assessments saved:", saved)
    print("Experimental anomalies:", len(anomalies))

    for item in anomalies[:10]:
        print(
            item["hostname"],
            item["window_start"],
            item["predicted_class"],
            f"score={item['anomaly_score']:.4f}",
        )


def main():
    parser = argparse.ArgumentParser(description="SentinelSOC machine learning engine")

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    commands.add_parser("train")

    score_parser = commands.add_parser("score")

    score_parser.add_argument(
        "--hours",
        type=int,
        default=24,
    )

    arguments = parser.parse_args()

    if arguments.command == "train":
        train()
    else:
        score(arguments.hours)


if __name__ == "__main__":
    main()
