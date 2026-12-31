import numpy as np
import pandas as pd

from ai_engine.phase20.features import build_windows

SEED = 42
SYNTHETIC_WINDOWS = 480

LABELS = [
    "normal",
    "credential_anomaly",
    "network_anomaly",
]


def generate_dataset():
    rng = np.random.default_rng(SEED)

    events = []
    labels = []

    origin = pd.Timestamp("2026-01-01", tz="UTC")

    for index in range(SYNTHETIC_WINDOWS):
        start = origin + pd.Timedelta(minutes=index * 5)

        hostname = f"synthetic-host-{index % 3 + 1}"

        label = str(
            rng.choice(
                LABELS,
                p=[0.75, 0.15, 0.10],
            )
        )

        successes = int(rng.poisson(4))
        failures = int(rng.poisson(1))
        network = int(rng.poisson(0.7))
        files = int(rng.poisson(1))
        malware = 0

        source_pool = int(rng.integers(1, 5))
        user_pool = int(rng.integers(1, 5))
        destination_pool = int(rng.integers(1, 5))

        # Include occasional legitimate activity bursts.
        if label == "normal" and rng.random() < 0.08:
            failures += int(rng.integers(3, 8))
            network += int(rng.integers(1, 5))

        if label == "credential_anomaly":
            failures += int(rng.integers(2, 15))
            source_pool = int(rng.integers(2, 13))
            user_pool = int(rng.integers(2, 12))

        if label == "network_anomaly":
            network += int(rng.integers(2, 17))
            destination_pool = int(rng.integers(6, 25))

        event_counts = [
            ("auth_success", successes),
            ("auth_failure", failures),
            ("network_alert", network),
            ("file_change", files),
            ("malware_alert", malware),
            ("system_event", 1),
        ]

        for event_type, count in event_counts:
            for _ in range(count):
                source = int(rng.integers(1, source_pool + 1))
                destination = int(rng.integers(1, destination_pool + 1))
                username = int(rng.integers(1, user_pool + 1))

                events.append(
                    {
                        "hostname": hostname,
                        "timestamp": (
                            start + pd.Timedelta(seconds=int(rng.integers(0, 300)))
                        ),
                        "event_type": event_type,
                        "source_ip": f"192.0.2.{source}",
                        "destination_ip": (
                            f"198.51.100.{destination}"
                            if event_type == "network_alert"
                            else None
                        ),
                        "username": (
                            f"synthetic-user-{username}"
                            if event_type.startswith("auth_")
                            else None
                        ),
                    }
                )

        labels.append(
            {
                "hostname": hostname,
                "window_start": start,
                "label": label,
            }
        )

    windows = build_windows(events)

    return (
        windows.merge(
            pd.DataFrame(labels),
            on=["hostname", "window_start"],
            validate="one_to_one",
        )
        .sort_values("window_start")
        .reset_index(drop=True)
    )


def split_dataset(dataset):
    ordered = dataset.sort_values("window_start").reset_index(drop=True)

    first = int(len(ordered) * 0.60)
    second = int(len(ordered) * 0.80)

    return (
        ordered.iloc[:first].copy(),
        ordered.iloc[first:second].copy(),
        ordered.iloc[second:].copy(),
    )
