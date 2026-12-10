#This runs the exact the exact same train/test split and synthetic attack suite under 4 configuration:
#   1. Rules only ( rule_score > 0 -> Challenge, rule_score >= RULE_DENY_FLOOR -> DENY)
#   2. Isolation Forest only (percentile-calibrated anomay_score with rolling wnidow ; can CHALLENGE only, no DENY without deterministic evidence)
#   3. Rules + Isolation Forest
#   4. Full combined system

from collections import deque
from anomaly import score_batch, train_model
from pdp import RULE_DENY_FLOOR, THREAT_DENY_FLOOR, calibrate, make_decision
from pipeline import load_split
from rules import score_rules
from scoring import DEFAULT_WEIGHTS, calculate_risk_score
from threat_intel import check_threat_intel
from weight_sensitivity import build_injected_cases

def _metrics(clean_decisions, inj_decisions, positives):
    n_attacks = sum(1 for is_atk, _ in inj_decisions if is_atk)
    tp = sum(1 for is_atk, d in inj_decisions if is_atk and d in positives)
    fp = sum(1 for is_atk, d in inj_decisions if not is_atk and d in positives)
    fp += sum(1 for d in clean_decisions if d in positives)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / n_attacks if n_attacks else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return tp, n_attacks, fp, prec, rec, f1

def run_ablation(mode, train_parts, test_parts, inj_parts, window_size=5000, recalibrate_every=500):
    use_rules = mode in ("rules_only", "rules_plus_anomaly", "combined")
    use_anomaly = mode in ("anomaly_only", "rules_plus_anomaly", "combined")
    use_threat = mode == "combined"

    def score_one(r,a,t):
        rs = r if use_rules else 0
        ans = a if use_anomaly else 0.0
        ts = t if use_threat else 0
        return rs, ans, ts, calculate_risk_score(rs, ans, ts, weights=DEFAULT_WEIGHTS)

    if mode == "rules_only":
        def decide_rules_only(r):
            if r >= RULE_DENY_FLOOR:
                return "DENY"
            if r >0:
                return "CHALLENGE"
            return "ALLOW"

        clean_dec = [decide_rules_only(r) for r, _, _ in test_parts]
        inj_dec = [(is_atk, decide_rules_only(r)) for is_atk, (r, _, _) in inj_parts]
        return clean_dec, inj_dec

    train_risks = [score_one(r, a, t)[3] for r, a, t in train_parts]
    challenge_t, deny_t = calibrate(train_risks, 95, 99)
    window = deque(train_risks[-window_size:], maxlen=window_size)
    seen = 0

    clean_dec = []
    for r, a, t in test_parts:
        rs, _, ts, risk = score_one(r, a, t)
        has_ev = rs > 0 or ts > 0
        d = make_decision(risk, has_ev, challenge_t, deny_t, rule_score=rs, threat_score=ts)
        clean_dec.append(d)
        if rs < RULE_DENY_FLOOR and ts < THREAT_DENY_FLOOR:
            window.append(risk)
            seen += 1
            if seen % recalibrate_every == 0:
                challenge_t, deny_t = calibrate(window, 95, 99)

    inj_dec = []
    for is_atk, (r, a, t) in inj_parts:
        rs, _, ts, risk = score_one(r, a, t)
        has_ev = rs > 0 or ts > 0
        d = make_decision(risk, has_ev, challenge_t, deny_t, rule_score=rs, threat_score=ts)
        inj_dec.append((is_atk, d))

    return clean_dec, inj_dec

def main():
    
    train, test = load_split()
    train_model(train)
    injected = build_injected_cases(train + test)
    train_a = score_batch(train)
    all_a = score_batch(test + [e for _, _, e in injected])
    test_a, inj_a = all_a[:len(test)], all_a[len(test):]

    def precompute(events, anomalies):
        return [(score_rules(e)[0], a, check_threat_intel(e)) for e, a in zip(events, anomalies)]
    train_parts = precompute(train, train_a)
    test_parts = precompute(test, test_a)
    inj_parts = [(is_atk, p) for (_, is_atk, _), p in zip(injected, precompute([e for _, _, e in injected], inj_a))]
    
    modes = [
        ("rules_only", "Rules only"),
        ("anomaly_only", "Isolation Forest only"),
        ("rules_plus_anomaly", "Rules + Isolation Forest"),
        ("combined", "Combined (Rules + IF + Threat)"),
    ]

    print(f"{'Configuration':32} | {'Flagged (C|D)':18} | {'Blocked (DENY)':18} | Clean non-ALLOW")
    print("-" * 92)

    for key, label in modes:
        clean_dec, inj_dec = run_ablation(key, train_parts, test_parts, inj_parts)
        ftp, fn, _, fp, fr, ff1 = _metrics(clean_dec, inj_dec, {"CHALLENGE", "DENY"})
        btp, bn, _, bp, br, bf1 = _metrics(clean_dec, inj_dec, {"DENY"})
        clean_flagged = sum(1 for d in clean_dec if d != "ALLOW")
        print(
            f"{label:32} | {ftp:2}/{fn} (F1 {ff1:.3f})   | {btp:2}/{bn} (F1 {bf1:.3f})   | {clean_flagged}"
        )
if __name__ == "__main__":
    main()
