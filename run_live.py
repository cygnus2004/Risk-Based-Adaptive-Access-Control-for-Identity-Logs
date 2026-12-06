import time
from pipeline import load_split, fit, process_event
from anomaly import score_batch
from pep import enforce_decision

N = 200   # number of events to stream

train, test = load_split()
system = fit(train)
sample = test[:N]
batch_scores = score_batch(sample)

mismatches = 0
for event, batch_a in zip(sample, batch_scores):
    live = process_event(event, system)                      # scores this one event
    batch = process_event(event, system, anomaly_score=batch_a, update_window=False)
    if live["decision"] != batch["decision"] or live["risk"] != batch["risk"]:
        mismatches += 1
    if live["decision"] != "ALLOW":
        enforce_decision(event, live["risk"], live["decision"])
        print(live["decision"], live["risk"], event["event_name"], live["reasons"])
    time.sleep(0.02)

print(f"streamed {N} events, mismatches between live and batch: {mismatches}")