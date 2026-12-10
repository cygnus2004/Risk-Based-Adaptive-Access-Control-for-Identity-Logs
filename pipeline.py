from rules import score_rules
from threat_intel import check_threat_intel
from anomaly import train_model, score_batch, check_anomaly
from scoring import calculate_risk_score, DEFAULT_WEIGHTS
from pdp import calibrate, make_decision, RULE_DENY_FLOOR, THREAT_DENY_FLOOR
from parser import load_events
from filters import is_identity_event
from collections import deque

def fit(train_events, challenge_pct=95, deny_pct=99, window_size=5000,recalibrate_every=500, weights=DEFAULT_WEIGHTS):
    train_model(train_events)
    anomaly_scores = score_batch(train_events)
    risks = []
    for event, a in zip(train_events, anomaly_scores):
        rule_score, _ = score_rules(event)
        threat_score = check_threat_intel(event)
        risks.append(calculate_risk_score(rule_score, a, threat_score, weights=weights))
    window = deque(risks[-window_size:], maxlen=window_size)
    challenge_t, deny_t = calibrate(risks, challenge_pct, deny_pct)
    return {
        "challenge_t": challenge_t, 
        "deny_t": deny_t, 
        "challenge_pct":challenge_pct,
        "deny_pct":deny_pct,
        "window":window, 
        "recalibrate_every": recalibrate_every, 
        "seen": 0,
        "weights": weights,
        }

def process_event(event, system, anomaly_score=None, update_window=True):
    if anomaly_score is None:
        anomaly_score = check_anomaly(event)
    rule_score, reasons = score_rules(event)
    threat_score = check_threat_intel(event)
    if threat_score > 0:
        reasons.append("threat_intel")
    has_evidence = rule_score > 0 or threat_score > 0
    risk = calculate_risk_score(rule_score, anomaly_score, threat_score, weights=system.get("weights", DEFAULT_WEIGHTS),)
    weights = system.get("weights", DEFAULT_WEIGHTS)
    w_rule, w_anom, w_threat = weights
    contributions = {
        "rule": w_rule * min(rule_score, 100),
        "anomaly": w_anom * anomaly_score,
        "threat_intel": w_threat * threat_score,
    }
    dominant_signal = max(contributions, key=contributions.get)
    decision = make_decision(risk, has_evidence, system["challenge_t"], system["deny_t"], rule_score=rule_score, threat_score=threat_score)

    if ( update_window and "window" in system and rule_score < RULE_DENY_FLOOR and threat_score < THREAT_DENY_FLOOR):
        system["window"].append(risk)
        system["seen"]+=1
        if system["seen"] % system["recalibrate_every"] == 0:
            system["challenge_t"], system["deny_t"] = calibrate(
                system["window"], system["challenge_pct"], system["deny_pct"]
            )
    
    return {
        "event_id": event["event_id"],
        "risk": risk,
        "decision": decision,
        "reasons": reasons,
        "anomaly": round(anomaly_score, 2),
        "rule_score": rule_score,
        "threat_score": threat_score,
        "dominant_signal": dominant_signal,
    }

def load_split(path="demodata.csv", train_fraction=0.70):
    events = [e for e in load_events(path) if is_identity_event(e)]
    events.sort(key=lambda e: e["event_time"] or "")
    split = int(len(events) * train_fraction)
    return events[:split], events[split:]