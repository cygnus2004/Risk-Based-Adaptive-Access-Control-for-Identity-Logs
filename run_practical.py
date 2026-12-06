import csv
import os
from collections import defaultdict

from anomaly import load_state, score_batch
from parser import iter_events
from pipeline import process_event

PRACTICAL_CSV = "practical_dataset.csv"
MODEL_PATH = "model_state.joblib"


def _confusion_metrics(y_true, y_pred):
    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt and yp)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if not yt and yp)
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if not yt and not yp)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt and not yp)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return tp, fp, tn, fn, prec, rec, f1


def main():
    if not os.path.isfile(PRACTICAL_CSV):
        raise FileNotFoundError(f"{PRACTICAL_CSV} not found. Run: python generate_practical_dataset.py")

    system = load_state(MODEL_PATH)
    print(f"Loaded {MODEL_PATH} | cutoffs: CHALLENGE >= {system['challenge_t']:.2f}, DENY >= {system['deny_t']:.2f}")

    with open(PRACTICAL_CSV, newline="", encoding="utf-8") as f:
        meta = [(r["scenario"], r["expected_is_attack"] == "1") for r in csv.DictReader(f)]

    events = list(iter_events(PRACTICAL_CSV))
    scores = score_batch(events)

    results = [
        process_event(e, system, anomaly_score=a, update_window=False)
        for e, a in zip(events, scores)
    ]

    by_scenario = defaultdict(list)
    for (scenario, _), res in zip(meta, results):
        by_scenario[scenario].append(res["decision"])

    print("\nPer-scenario decisions:")
    for scenario in sorted(by_scenario):
        decs = by_scenario[scenario]
        print(
            f"  {scenario:22} total={len(decs):3}  "
            f"DENY={decs.count('DENY'):3}  CHALLENGE={decs.count('CHALLENGE'):3}  ALLOW={decs.count('ALLOW'):3}"
        )

    y_true = [is_atk for _, is_atk in meta]
    for label, positives in [("flagged (CHALLENGE | DENY)", {"CHALLENGE", "DENY"}), ("blocked (DENY only)     ", {"DENY"})]:
        y_pred = [r["decision"] in positives for r in results]
        tp, fp, tn, fn, prec, rec, f1 = _confusion_metrics(y_true, y_pred)
        print(
            f"\n{label}: TP={tp}  FP={fp}  TN={tn}  FN={fn} | "
            f"Precision={prec:.3f}  Recall={rec:.3f}  F1={f1:.3f}"
        )


if __name__ == "__main__":
    main()
