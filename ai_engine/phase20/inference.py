from datetime import timedelta

import numpy as np
import pandas as pd

from ai_engine.phase20.features import FEATURES, WINDOW_MINUTES
from ai_engine.phase20.model import rule_predictions


def explain_window(row, reference):
    signals = []

    for feature in FEATURES:
        observed = float(row[feature])
        median = reference[feature]["median"]
        scale = reference[feature]["scale"]

        deviation = (observed - median) / scale

        if abs(deviation) < 1:
            continue

        signals.append(
            {
                "feature": feature,
                "observed": round(observed, 4),
                "baseline_median": round(median, 4),
                "direction": ("above_baseline" if deviation > 0 else "below_baseline"),
                "relative_deviation": round(abs(deviation), 4),
            }
        )

    signals.sort(
        key=lambda item: item["relative_deviation"],
        reverse=True,
    )

    return signals[:3]


def score_windows(bundle, windows):
    if windows.empty:
        return []

    matrix = windows[FEATURES]

    if not np.isfinite(matrix.to_numpy(dtype=float)).all():
        raise ValueError("Invalid or non-finite ML features")

    scores = -bundle.anomaly_model.score_samples(matrix)

    classes = bundle.classifier.predict(matrix)
    probabilities = bundle.classifier.predict_proba(matrix)
    rules = rule_predictions(windows)

    results = []

    for row, score, label, probability, rule in zip(
        windows.to_dict(orient="records"),
        scores,
        classes,
        probabilities,
        rules,
        strict=True,
    ):
        start = pd.Timestamp(row["window_start"]).to_pydatetime()

        results.append(
            {
                "model_id": bundle.model_id,
                "training_source": "synthetic-lab",
                "hostname": str(row["hostname"]),
                "window_start": start,
                "window_end": start + timedelta(minutes=WINDOW_MINUTES),
                "anomaly_score": float(score),
                "threshold": bundle.threshold,
                "is_anomaly": bool(score > bundle.threshold),
                "predicted_class": str(label),
                "class_score": float(max(probability)),
                "rule_flag": bool(rule),
                "features": {feature: float(row[feature]) for feature in FEATURES},
                "explanations": explain_window(row, bundle.reference),
            }
        )

    return results


def assessment_summary(record):
    if record.is_anomaly:
        status = "Unusual activity identified"
    else:
        status = "No anomaly identified by this model"

    category = record.predicted_class.replace("_", " ")

    features = ", ".join(
        item["feature"].replace("_", " ") for item in record.explanations
    )

    summary = (
        f"{status}. Suggested activity pattern: {category}. "
        "This is an experimental ML assessment, not proof "
        "of a security incident."
    )

    if features:
        summary += f" Notable feature deviations: {features}."

    return summary
