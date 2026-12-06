import os
import time
from collections import Counter, deque

from anomaly import save_state, score_batch, train_model_from_files
from filters import is_identity_event
from parser import iter_events
from pdp import calibrate
from pipeline import process_event
from rules import score_rules
from scoring import DEFAULT_WEIGHTS, calculate_risk_score
from threat_intel import check_threat_intel

LOGS_DIR = os.path.join("..", "flaws_cloudtrail_logs")
TRAIN_FILES = [os.path.join(LOGS_DIR, f"flaws_cloudtrail{i:02d}_refined.csv") for i in range(16)]      # 00-15 (80%)
TEST_FILES = [os.path.join(LOGS_DIR, f"flaws_cloudtrail{i:02d}_refined.csv") for i in range(16, 20)]   # 16-19 (20%)
MODEL_PATH = "model_state.joblib"


def main():
    t0 = time.time()
    print(f"Training IsolationForest(n_estimators=200, max_samples=2048) on {len(TRAIN_FILES)} files (00-15, 80%)...")
    anomaly_scores = train_model_from_files(
        TRAIN_FILES,
        n_estimators=200,
        max_samples=2048,
        n_jobs=-1,
    )
    print(f"Model trained on {len(anomaly_scores)} identity events in {time.time() - t0:.1f}s")

    risks = []
    idx = 0
    for path in TRAIN_FILES:
        for event in iter_events(path):
            if not is_identity_event(event):
                continue
            rule_score, _ = score_rules(event)
            threat_score = check_threat_intel(event)
            risks.append(calculate_risk_score(rule_score, anomaly_scores[idx], threat_score, weights=DEFAULT_WEIGHTS))
            idx += 1

    window_size = 5000
    challenge_t, deny_t = calibrate(risks, 95, 99)
    system = {
        "challenge_t": challenge_t,
        "deny_t": deny_t,
        "challenge_pct": 95,
        "deny_pct": 99,
        "window": deque(risks[-window_size:], maxlen=window_size),
        "recalibrate_every": 500,
        "seen": 0,
        "weights": DEFAULT_WEIGHTS,
    }
    save_state(MODEL_PATH, extra=system)
    size_mb = os.path.getsize(MODEL_PATH) / (1024 * 1024)
    print(f"Calibrated train cutoffs: CHALLENGE >= {challenge_t:.2f}, DENY >= {deny_t:.2f}")
    print(f"Saved {MODEL_PATH} ({size_mb:.2f} MB)")

    print(f"\nTesting on {len(TEST_FILES)} test-split files (16-19, 20%)...")
    decisions = Counter()
    signals = Counter()
    total_test = 0
    for path in TEST_FILES:
        events = [e for e in iter_events(path) if is_identity_event(e)]
        events.sort(key=lambda e: e["event_time"] or "")
        scores = score_batch(events)
        for event, a in zip(events, scores):
            res = process_event(event, system, anomaly_score=a, update_window=True)
            decisions[res["decision"]] += 1
            for r in res["reasons"]:
                signals[r] += 1
        total_test += len(events)

    print(f"Test events (16-19): {total_test}")
    print(f"  decisions: {dict(decisions)}")
    print(f"  signals  : {dict(signals.most_common())}")
    print(f"  cutoffs after test: CHALLENGE >= {system['challenge_t']:.2f}, DENY >= {system['deny_t']:.2f}")


if __name__ == "__main__":
    main()
