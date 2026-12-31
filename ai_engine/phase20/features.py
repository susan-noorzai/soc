import pandas as pd

WINDOW_MINUTES = 5

FEATURES = [
    "event_count",
    "auth_failures",
    "auth_successes",
    "failed_users",
    "unique_sources",
    "unique_destinations",
    "network_alerts",
    "file_changes",
    "malware_alerts",
    "auth_failure_ratio",
]


def normalize_type(value):
    return str(getattr(value, "value", value))


def normalize_identifier(value):
    if value is None or pd.isna(value):
        return None

    return str(value).strip() or None


def build_windows(rows):
    columns = ["hostname", "window_start", *FEATURES]

    if not rows:
        return pd.DataFrame(columns=columns)

    frame = pd.DataFrame(rows)

    required = {
        "hostname",
        "timestamp",
        "event_type",
        "source_ip",
        "destination_ip",
        "username",
    }

    missing = required - set(frame.columns)

    if missing:
        raise ValueError(f"Missing event fields: {missing}")

    frame["timestamp"] = pd.to_datetime(
        frame["timestamp"],
        utc=True,
        errors="raise",
    )

    if frame["timestamp"].isna().any():
        raise ValueError("Missing event timestamp")

    if frame["hostname"].isna().any():
        raise ValueError("Missing event hostname")

    frame["window_start"] = frame["timestamp"].dt.floor("5min")

    frame["event_type"] = frame["event_type"].map(normalize_type)

    for column in ["source_ip", "destination_ip", "username"]:
        frame[column] = frame[column].map(normalize_identifier)

    result = []

    for (hostname, start), group in frame.groupby(
        ["hostname", "window_start"],
        sort=True,
    ):
        failures = group[group["event_type"] == "auth_failure"]
        successes = group[group["event_type"] == "auth_success"]

        failure_count = len(failures)
        success_count = len(successes)
        auth_total = failure_count + success_count

        result.append(
            {
                "hostname": str(hostname),
                "window_start": start,
                "event_count": len(group),
                "auth_failures": failure_count,
                "auth_successes": success_count,
                "failed_users": failures["username"].nunique(),
                "unique_sources": group["source_ip"].nunique(),
                "unique_destinations": group["destination_ip"].nunique(),
                "network_alerts": int((group["event_type"] == "network_alert").sum()),
                "file_changes": int((group["event_type"] == "file_change").sum()),
                "malware_alerts": int((group["event_type"] == "malware_alert").sum()),
                "auth_failure_ratio": (
                    failure_count / auth_total if auth_total else 0.0
                ),
            }
        )

    return (
        pd.DataFrame(result, columns=columns)
        .sort_values(["window_start", "hostname"])
        .reset_index(drop=True)
    )
