from collections import Counter
from parser import load_events
from filters import is_identity_event
from rules import RULES, score_rules
from threat_intel import check_threat_intel
from scoring import calculate_risk_score
from pdp import calibrate, make_decision
from anomaly import train_model, score_batch

TRAIN_FRACTION = 0.70

def score_events(events, anomaly_scores):
    """Turn events into (event, has_evidence, risk, reasons, rule_score, threat_score) tuples."""
    scored = []
    for event, anomaly_score in zip(events, anomaly_scores):
        rule_score, reasons = score_rules(event)
        threat_score = check_threat_intel(event)
        has_evidence = rule_score > 0 or threat_score > 0
        risk = calculate_risk_score(rule_score, anomaly_score, threat_score)
        scored.append((event, has_evidence, risk, reasons, rule_score, threat_score))
    return scored

events = [e for e in load_events("demodata.csv") if is_identity_event(e)]
events.sort(key=lambda e: e["event_time"] or "")

split = int(len(events) * TRAIN_FRACTION)
train = events[:split]
test = events[split:]

print(f"identity events : {len(events)}")
print(f"train (70%)     : {len(train)}  {train[0]['event_time']} -> {train[-1]['event_time']}")
print(f"test  (30%)     : {len(test)}  {test[0]['event_time']} -> {test[-1]['event_time']}")

train_model(train)

train_scored = score_events(train, score_batch(train))
test_scored = score_events(test, score_batch(test))
train_risks = [risk for _, _, risk, _, _, _ in train_scored]

for c_pct, d_pct in [(90,98),(95,99),(97,99.5)]:
    challenge_t, deny_t = calibrate(train_risks, c_pct, d_pct)
    decisions =Counter()
    per_rule = {name: Counter() for name, _ in RULES}
    for event, has_evidence, risk, reasons, rule_score, threat_score in test_scored:
        decision = make_decision(
            risk, has_evidence, challenge_t, deny_t,
            rule_score=rule_score, threat_score=threat_score,
        )
        decisions[decision] += 1
        for name in reasons:
            per_rule[name][decision] += 1
    print(f"\npolicy {c_pct}/{d_pct}: cutoffs {challenge_t:.2f}/{deny_t:.2f} -> {dict(decisions)}")
    for name, _ in RULES:
        if sum(per_rule[name].values()):
            print(f"    {name:22} {dict(per_rule[name])}")


import numpy as np
from features import build_baseline, get_actor_key

base = build_baseline(train)
test_risks = [r for _, _, r, _, _, _ in test_scored]
for label, risks in [("train", train_risks), ("test", test_risks)]:
    print(label, [round(float(np.percentile(risks, p)), 2) for p in (50, 90, 95, 99)])

unseen_actor = sum(1 for e in test if base["actor"].get(get_actor_key(e), 0) == 0)
unseen_ip = sum(1 for e in test if base["ip"].get(e["source_ip"], 0) == 0)
print("test events with unseen actor:", unseen_actor, "| unseen ip:", unseen_ip)