from collections import Counter
from pipeline import load_split, fit, process_event
from anomaly import score_batch

train, test = load_split()
system = fit(train)
scores = score_batch(test)

decisions = Counter()
for event, a in zip(test, scores):
    result = process_event(event, system, anomaly_score=a)
    decisions[result["decision"]] += 1
print(dict(decisions))