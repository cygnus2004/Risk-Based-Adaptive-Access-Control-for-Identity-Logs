import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from features import (
    build_baseline,
    build_feature_table,
    empty_baseline,
    event_to_features,
    update_baseline,
)
from filters import is_identity_event
from parser import iter_events

_state = {}

def train_model(events, n_estimators=100, max_samples="auto", n_jobs=None):
    baseline = build_baseline(events)
    X = build_feature_table(events, baseline)

    model = IsolationForest(
        n_estimators=n_estimators,
        max_samples=max_samples,
        random_state=42,
        n_jobs=n_jobs,
    )
    model.fit(X)

    raw = -model.score_samples(X)

    _state["baseline"] = baseline
    _state["model"] = model
    _state["low"] = float(raw.min())
    _state["high"] = float(raw.max())


def train_model_from_files(csv_paths, n_estimators=200, max_samples=2048, n_jobs=-1, chunksize=50000):
    """Stream multiple CSVs in chunks to build baseline and fit IsolationForest."""
    baseline = empty_baseline()
    for path in csv_paths:
        chunk = [e for e in iter_events(path, chunksize=chunksize) if is_identity_event(e)]
        update_baseline(baseline, chunk)

    X = np.empty((baseline["total"], 6), dtype=np.float32)
    idx = 0
    for path in csv_paths:
        for e in iter_events(path, chunksize=chunksize):
            if is_identity_event(e):
                X[idx] = event_to_features(e, baseline)
                idx += 1

    model = IsolationForest(
        n_estimators=n_estimators,
        max_samples=max_samples,
        random_state=42,
        n_jobs=n_jobs,
    )
    model.fit(X)

    raw = -model.score_samples(X)
    _state["baseline"] = baseline
    _state["model"] = model
    _state["low"] = float(raw.min())
    _state["high"] = float(raw.max())
    return [_normalize(float(r)) for r in raw]


def save_state(path="model_state.joblib", extra=None):
    """Save trained anomaly state (and optional pipeline system dict) to disk."""
    payload = dict(_state)
    if extra is not None:
        payload["system"] = extra
    joblib.dump(payload, path)
    return path


def load_state(path="model_state.joblib"):
    """Load trained anomaly state from disk and return optional pipeline system dict."""
    payload = joblib.load(path)
    _state.clear()
    _state["baseline"] = payload["baseline"]
    _state["model"] = payload["model"]
    _state["low"] = payload["low"]
    _state["high"] = payload["high"]
    return payload.get("system")

def _normalize(raw):
    span = _state["high"] - _state["low"]
    if span == 0:
        return 0.0
    scaled = (raw - _state["low"]) / span * 100
    return float(np.clip(scaled, 0, 100))

def score_batch(events):
    X = build_feature_table(events, _state["baseline"])
    raw = -_state["model"].score_samples(X)
    return [_normalize(r) for r in raw]

def check_anomaly(event):
    x = event_to_features(event, _state["baseline"])
    raw = -_state["model"].score_samples([x])[0]
    return _normalize(raw)


#------------------------TEST__CODE-------------------------

if __name__ == "__main__":
    from parser import load_events

    events = load_events("demodata.csv")
    train_model(events)
    scores = score_batch(events)

    def avg(label, subset):
        print(label, round(sum(subset) / len(subset), 1), f"(n={len(subset)})")

    scored = list(zip(scores, events))
    avg("all events      ", [s for s, e in scored])
    avg("root logins     ", [s for s, e in scored if e["event_name"] == "ConsoleLogin" and e["user_type"] == "Root"])
    avg("CreateUser      ", [s for s, e in scored if e["event_name"] == "CreateUser"])
    avg("AttachUserPolicy", [s for s, e in scored if e["event_name"] == "AttachUserPolicy"])

    buckets = {"0-20": 0, "20-40": 0, "40-60": 0, "60-80": 0, "80-100": 0}
    for s in scores:
        key = "0-20" if s < 20 else "20-40" if s < 40 else "40-60" if s < 60 else "60-80" if s < 80 else "80-100"
        buckets[key] += 1
    print(buckets)

    ranked = sorted(zip(scores, events), key=lambda p: p[0], reverse=True)[:10]
    for score, e in ranked:
        print(round(score, 1), e["event_name"], e["user_type"], e["source_ip"], e["event_time"])
        