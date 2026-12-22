"""Loads the trained risk model and scores a run's findings.

If the model file is missing (e.g. a fresh checkout before `train_model.py`
has ever been run), inference falls back to a simple rule-derived estimate
instead of crashing the pipeline -- a Block/Quarantine decision should never
depend on a model file being present.
"""
from __future__ import annotations

from pathlib import Path
from typing import Iterable

from .features import extract_features
from .rules import rule_score
from .schema import Finding

MODEL_PATH = Path(__file__).parent / "models" / "risk_model.pkl"

_model = None
_model_load_attempted = False


def _load_model():
    global _model, _model_load_attempted
    if _model_load_attempted:
        return _model
    _model_load_attempted = True
    if MODEL_PATH.exists():
        import joblib

        _model = joblib.load(MODEL_PATH)
    return _model


def predict_probability(findings: Iterable[Finding]) -> float:
    """Return P(this run is high-risk) in [0, 1]."""
    findings = list(findings)
    model = _load_model()

    if model is None:
        # Fallback: squash the rule score into a pseudo-probability so the
        # rest of the engine behaves sensibly even without a trained model.
        return min(1.0, rule_score(findings) / 100.0)

    features = [extract_features(findings)]
    return float(model.predict_proba(features)[0][1])
