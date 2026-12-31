import hashlib
from dataclasses import dataclass
from importlib.metadata import version
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from ai_engine.phase20.dataset import (
    SEED,
    generate_dataset,
    split_dataset,
)
from ai_engine.phase20.features import FEATURES


@dataclass
class ModelBundle:
    anomaly_model: IsolationForest
    classifier: Pipeline
    threshold: float
    reference: dict
    model_id: str
    report: dict


def model_identifier():
    digest = hashlib.sha256()

    for filename in ["features.py", "dataset.py", "model.py"]:
        digest.update(Path(__file__).with_name(filename).read_bytes())

    for package in ["numpy", "pandas", "scikit-learn"]:
        digest.update(version(package).encode())

    return digest.hexdigest()


def rule_predictions(frame):
    return (
        (
            (frame["auth_failures"] >= 5)
            | (frame["network_alerts"] >= 3)
            | (frame["malware_alerts"] > 0)
        )
        .astype(int)
        .to_numpy()
    )


def binary_metrics(actual, predicted):
    tn, fp, fn, tp = confusion_matrix(
        actual,
        predicted,
        labels=[0, 1],
    ).ravel()

    return {
        "precision": float(precision_score(actual, predicted, zero_division=0)),
        "recall": float(recall_score(actual, predicted, zero_division=0)),
        "f1": float(f1_score(actual, predicted, zero_division=0)),
        "true_positives": int(tp),
        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "false_positive_rate": (float(fp / (fp + tn)) if fp + tn else 0.0),
    }


def train_models():
    dataset = generate_dataset()

    train, calibration, test = split_dataset(dataset)

    normal_train = train[train["label"] == "normal"]
    normal_calibration = calibration[calibration["label"] == "normal"]

    if len(normal_train) < 50 or len(normal_calibration) < 20:
        raise ValueError("Insufficient normal baseline data")

    anomaly = IsolationForest(
        n_estimators=150,
        contamination="auto",
        random_state=SEED,
        n_jobs=1,
    )

    anomaly.fit(normal_train[FEATURES])

    calibration_scores = -anomaly.score_samples(normal_calibration[FEATURES])

    threshold = float(np.quantile(calibration_scores, 0.95))

    classifier = Pipeline(
        [
            ("scaler", StandardScaler()),
            (
                "classifier",
                LogisticRegression(
                    max_iter=1000,
                    class_weight="balanced",
                    random_state=SEED,
                ),
            ),
        ]
    )

    classifier.fit(
        train[FEATURES],
        train["label"],
    )

    actual = (test["label"] != "normal").astype(int).to_numpy()

    anomaly_scores = -anomaly.score_samples(test[FEATURES])

    anomaly_predictions = (anomaly_scores > threshold).astype(int)

    class_predictions = classifier.predict(test[FEATURES])

    class_binary = (class_predictions != "normal").astype(int)

    reference = {}

    for feature in FEATURES:
        values = normal_train[feature]

        reference[feature] = {
            "median": float(values.median()),
            "scale": max(
                1.0,
                float(values.quantile(0.75) - values.quantile(0.25)),
            ),
        }

    identifier = model_identifier()

    report = {
        "model_id": identifier,
        "training_source": "synthetic-lab",
        "experimental": True,
        "dataset_windows": len(dataset),
        "training_windows": len(train),
        "normal_training_windows": len(normal_train),
        "calibration_windows": len(calibration),
        "evaluation_windows": len(test),
        "evaluation_anomalies": int(actual.sum()),
        "anomaly_threshold": threshold,
        "features": FEATURES,
        "isolation_forest": binary_metrics(
            actual,
            anomaly_predictions,
        ),
        "logistic_regression": binary_metrics(
            actual,
            class_binary,
        ),
        "illustrative_rule_baseline": binary_metrics(
            actual,
            rule_predictions(test),
        ),
        "multiclass_macro_f1": float(
            f1_score(
                test["label"],
                class_predictions,
                average="macro",
                zero_division=0,
            )
        ),
    }

    return ModelBundle(
        anomaly_model=anomaly,
        classifier=classifier,
        threshold=threshold,
        reference=reference,
        model_id=identifier,
        report=report,
    )
