import os
import time
import numpy as np
from pipeline import load_split, fit, process_event
from anomaly import load_state, save_state, score_batch
from pep import enforce_decision

N = 200   # number of events to stream
LIVE_STATE_PATH = "live_state.joblib"

train, test = load_split()
if os.path.isfile(LIVE_STATE_PATH):
    system = load_state(LIVE_STATE_PATH)
else:
    system = fit(train)
sample = test[:N]
batch_scores = score_batch(sample)

mismatches = 0
latencies_ms = []
for event, batch_a in zip(sample, batch_scores):
    t0 = time.perf_counter()
    live = process_event(event, system)                      # scores this one event
    latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    batch = process_event(event, system, anomaly_score=batch_a, update_window=False)
    if live["decision"] != batch["decision"] or live["risk"] != batch["risk"]:
        mismatches += 1
    if live["decision"] != "ALLOW":
        enforce_decision(event, live["risk"], live["decision"], reasons=live["reasons"], rule_score=live["rule_score"], anomaly_score=live["anomaly"], threat_score=live["threat_score"], dominant_signal=live["dominant_signal"],)
        print(live["decision"], live["risk"], event["event_name"], live["reasons"])
    time.sleep(0.02)

save_state(LIVE_STATE_PATH, extra=system)
avg_ms = float(np.mean(latencies_ms))
p95_ms = float(np.percentile(latencies_ms, 95))
throughput = 1000.0 / avg_ms if avg_ms > 0 else 0.0
print(
    f"streamed {N} events, mismatches between live and batch: {mismatches} | "
    f"avg {avg_ms:.2f} ms/event (p95 {p95_ms:.2f} ms), ~{throughput:.1f} events/sec"
)