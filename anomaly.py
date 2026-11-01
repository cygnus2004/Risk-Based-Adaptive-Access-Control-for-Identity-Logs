import numpy as np
from sklearn.ensemble import IsolationForest
from features import build_baseline, build_feature_table, event_to_features

_state = {}

def train_model(events):
    baseline = build_baseline(events)
    X = build_feature_table(events, baseline)

    model = IsolationForest(n_estimators=100, random_state=42)
    model.fit(X)

    raw = -model.score_samples(X)

    _state["baseline"] = baseline
    _state["model"] = model
    _state["low"] = float(raw.min())
    _state["high"] = float(raw.max())

def _normalize(raw):
    scaled = (raw - _state["low"]) / (_state["high"] - _state["low"]) * 100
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
        