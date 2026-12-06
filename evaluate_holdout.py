import os
from collections import Counter

from anomaly import load_state, score_batch
from filters import is_identity_event
from parser import iter_events
from pipeline import process_event

LOGS_DIR = os.path.join("..", "flaws_cloudtrail_logs")
HOLDOUT_FILES = [
    os.path.join(LOGS_DIR, "flaws_cloudtrail18.csv"),
    os.path.join(LOGS_DIR, "flaws_cloudtrail19.csv"),
]
MODEL_PATH = "model_state.joblib"


def main():
    system = load_state(MODEL_PATH)
    print(f"Loaded {MODEL_PATH} | initial cutoffs: CHALLENGE >= {system['challenge_t']:.2f}, DENY >= {system['deny_t']:.2f}")

    for path in HOLDOUT_FILES:
        events = [e for e in iter_events(path) if is_identity_event(e)]
        events.sort(key=lambda e: e["event_time"] or "")
        scores = score_batch(events)

        decisions = Counter()
        reasons = Counter()
        for event, a in zip(events, scores):
            res = process_event(event, system, anomaly_score=a, update_window=True)
            decisions[res["decision"]] += 1
            for r in res["reasons"]:
                reasons[r] += 1

        print(f"\n{os.path.basename(path)} ({len(events)} identity events):")
        print(f"  decisions: {dict(decisions)}")
        print(f"  signals  : {dict(reasons.most_common())}")
        print(f"  cutoffs  : CHALLENGE >= {system['challenge_t']:.2f}, DENY >= {system['deny_t']:.2f}")


if __name__ == "__main__":
    main()
