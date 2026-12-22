"""Builds the synthetic training set and trains the risk-classification model.

There is no real historical corpus of "this build was malicious / this one
was fine" for a student project to train on, so this script generates a
labeled synthetic dataset of plausible pipeline runs (clean, minor issues,
risky dependencies, SAST findings, leaked secrets, multi-issue builds),
labels each with an explicit ground-truth rule plus a little label noise
(so the boundary isn't perfectly linear), and fits a small classifier on
the resulting feature vectors (see features.py).

This is intentionally honest about being a demonstration model: the
labeling heuristic is documented below, and docs/ARCHITECTURE.md calls out
"train on real historical run data" as a concrete future-work item.

Run: python -m engine.train_model
"""
from __future__ import annotations

import csv
import random
from pathlib import Path

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, roc_auc_score

from .features import FEATURE_NAMES, extract_features
from .schema import Finding

HERE = Path(__file__).parent
DATA_CSV = HERE / "data" / "training_data.csv"
MODEL_PATH = HERE / "models" / "risk_model.pkl"

RANDOM_SEED = 42
N_SAMPLES_PER_SCENARIO = 120
LABEL_NOISE_RATE = 0.05


def _finding(category, severity, fixed=True, confidence=0.8):
    return Finding(
        tool="synthetic",
        category=category,
        severity=severity,
        rule_id="synthetic-rule",
        title="synthetic finding",
        fixed_version="1.2.3" if fixed else None,
        confidence=confidence,
    )


def _scenario_clean(rng: random.Random):
    if rng.random() < 0.5:
        return []
    return [_finding("sast", "LOW", confidence=rng.uniform(0.4, 0.6))]


def _scenario_minor(rng: random.Random):
    n = rng.randint(1, 3)
    cats = rng.choices(["sast", "dependency", "container"], k=n)
    return [
        _finding(c, rng.choice(["LOW", "MEDIUM"]), fixed=True, confidence=rng.uniform(0.5, 0.8))
        for c in cats
    ]


def _scenario_dependency_risk(rng: random.Random):
    n = rng.randint(1, 4)
    return [
        _finding(
            "dependency",
            rng.choice(["HIGH", "CRITICAL"]),
            fixed=rng.random() > 0.4,
            confidence=rng.uniform(0.7, 0.95),
        )
        for _ in range(n)
    ]


def _scenario_sast_risk(rng: random.Random):
    n = rng.randint(1, 3)
    return [
        _finding("sast", "HIGH", fixed=True, confidence=rng.uniform(0.6, 0.9))
        for _ in range(n)
    ]


def _scenario_secret_leak(rng: random.Random):
    findings = [_finding("secret", "CRITICAL", fixed=True, confidence=rng.uniform(0.9, 1.0))]
    if rng.random() < 0.3:
        findings.append(_finding("dependency", "MEDIUM", confidence=0.6))
    return findings


def _scenario_severe_multi(rng: random.Random):
    n = rng.randint(4, 8)
    cats = rng.choices(["sast", "dependency", "container", "iac"], k=n)
    findings = [
        _finding(c, rng.choice(["HIGH", "CRITICAL"]), fixed=rng.random() > 0.3, confidence=rng.uniform(0.7, 0.95))
        for c in cats
    ]
    if rng.random() < 0.5:
        findings.append(_finding("secret", "CRITICAL", confidence=0.95))
    return findings


_SCENARIOS = [
    _scenario_clean,
    _scenario_minor,
    _scenario_dependency_risk,
    _scenario_sast_risk,
    _scenario_secret_leak,
    _scenario_severe_multi,
]


def _ground_truth_label(findings) -> int:
    """Explicit, documented labeling rule used only to generate synthetic data."""
    has_secret = any(f.category == "secret" for f in findings)
    severe_count = sum(1 for f in findings if f.severity in ("CRITICAL", "HIGH"))
    unfixed_critical = any(
        f.category == "dependency" and f.severity == "CRITICAL" and not f.fixed_version
        for f in findings
    )
    if has_secret or unfixed_critical or severe_count >= 3 or len(findings) >= 6:
        return 1
    return 0


def generate_dataset(seed: int = RANDOM_SEED):
    rng = random.Random(seed)
    rows, labels = [], []

    for scenario in _SCENARIOS:
        for _ in range(N_SAMPLES_PER_SCENARIO):
            findings = scenario(rng)
            label = _ground_truth_label(findings)
            if rng.random() < LABEL_NOISE_RATE:
                label = 1 - label
            rows.append(extract_features(findings))
            labels.append(label)

    return rows, labels


def save_dataset_csv(rows, labels, path: Path = DATA_CSV):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(FEATURE_NAMES + ["label"])
        for row, label in zip(rows, labels):
            writer.writerow(row + [label])


def train():
    rows, labels = generate_dataset()
    save_dataset_csv(rows, labels)

    X_train, X_test, y_train, y_test = train_test_split(
        rows, labels, test_size=0.2, random_state=RANDOM_SEED, stratify=labels
    )

    clf = RandomForestClassifier(
        n_estimators=200, max_depth=6, random_state=RANDOM_SEED, class_weight="balanced"
    )
    clf.fit(X_train, y_train)

    preds = clf.predict(X_test)
    probs = clf.predict_proba(X_test)[:, 1]
    print(f"Holdout accuracy: {accuracy_score(y_test, preds):.3f}")
    print(f"Holdout ROC-AUC:  {roc_auc_score(y_test, probs):.3f}")

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(clf, MODEL_PATH)
    print(f"Saved model to {MODEL_PATH}")


if __name__ == "__main__":
    train()
