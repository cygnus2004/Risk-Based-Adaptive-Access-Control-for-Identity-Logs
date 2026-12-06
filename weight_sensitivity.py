import random
from collections import defaultdict

from anomaly import score_batch, train_model
from pdp import RULE_DENY_FLOOR, THREAT_DENY_FLOOR, calibrate, make_decision
from pipeline import load_split
from rules import score_rules
from scoring import calculate_risk_score
from threat_intel import check_threat_intel

WEIGHT_GRID = [
    (0.4, 0.3, 0.3),  # baseline
    (0.5, 0.2, 0.3),  # rule-heavy
    (0.3, 0.4, 0.3),  # anomaly-heavy
    (0.5, 0.3, 0.2),  # lower threat weight
    (0.6, 0.2, 0.2),  # strongly rule-driven
]


def build_injected_cases(events, n_per_type=5, seed=42):
    """Build synthetic attack and control events matching validation.py."""
    rng = random.Random(seed)
    by_type = defaultdict(list)
    for e in events:
        by_type[e["user_type"]].append(e)

    cases = {
        "root_login": ("Root", {"event_name": "ConsoleLogin", "console_login_result": "Success"}, True),
        "no_mfa_login": ("IAMUser", {"event_name": "ConsoleLogin", "mfa_used": "No", "console_login_result": "Success"}, True),
        "failed_console_login": ("IAMUser", {"event_name": "ConsoleLogin", "console_login_result": "Failure"}, True),
        "create_user_by_role": ("AssumedRole", {"event_name": "CreateUser"}, True),
        "admin_policy_attach": ("IAMUser", {"event_name": "AttachUserPolicy", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}, True),
        "create_access_key": ("IAMUser", {"event_name": "CreateAccessKey"}, True),
        "role_policy_change": ("AssumedRole", {"event_name": "AttachRolePolicy"}, True),
        "blocklisted_ip": ("IAMUser", {"event_name": "DescribeInstances", "source_ip": "203.0.113.50"}, True),
        "stop_logging": ("IAMUser", {"event_name": "StopLogging"}, True),
        "ctrl_login_with_mfa": ("IAMUser", {"event_name": "ConsoleLogin", "mfa_used": "Yes", "console_login_result": "Success"}, False),
        "ctrl_list_users": ("IAMUser", {"event_name": "ListUsers"}, False),
        "ctrl_describe": ("AssumedRole", {"event_name": "DescribeInstances"}, False),
        "update_trail": ("IAMUser", {"event_name": "UpdateTrail"}, True),
        "anomaly_only_unseen": (
            "Root",
            {
                "event_name": "PutBucketPolicy",
                "user_arn": "arn:aws:iam::999999999999:root",
                "source_ip": "192.0.2.99",
                "event_time": "2018-04-17T03:15:00Z",
                "error_code": "AccessDenied",
            },
            True,
        ),
    }

    injected = []
    for label, (user_type, changes, is_attack) in cases.items():
        for i in range(n_per_type):
            e = dict(rng.choice(by_type[user_type]))
            e.update({"mfa_used": None, "console_login_result": None, "policy_arn": None, "error_code": None})
            e.update(changes)
            e["event_id"] = f"SENS-{label}-{i}"
            injected.append((label, is_attack, e))
    return injected


def evaluate_weights(weights, train_parts, test_parts, inj_parts, window_size=5000, recalibrate_every=500):
    """Evaluate one weight tuple using precomputed rule, threat, and anomaly scores."""
    from collections import deque

    train_risks = [calculate_risk_score(r, a, t, weights=weights) for r, a, t in train_parts]
    challenge_t, deny_t = calibrate(train_risks, 95, 99)
    window = deque(train_risks[-window_size:], maxlen=window_size)
    seen = 0

    clean_decisions = []
    for r, a, t in test_parts:
        risk = calculate_risk_score(r, a, t, weights=weights)
        has_evidence = r > 0 or t > 0
        decision = make_decision(risk, has_evidence, challenge_t, deny_t, rule_score=r, threat_score=t)
        clean_decisions.append(decision)
        if r < RULE_DENY_FLOOR and t < THREAT_DENY_FLOOR:
            window.append(risk)
            seen += 1
            if seen % recalibrate_every == 0:
                challenge_t, deny_t = calibrate(window, 95, 99)

    inj_decisions = []
    for is_attack, (r, a, t) in inj_parts:
        risk = calculate_risk_score(r, a, t, weights=weights)
        has_evidence = r > 0 or t > 0
        decision = make_decision(risk, has_evidence, challenge_t, deny_t, rule_score=r, threat_score=t)
        inj_decisions.append((is_attack, decision))

    n_attacks = sum(1 for is_attack, _ in inj_decisions if is_attack)

    def metrics(flagged):
        tp = sum(1 for is_attack, d in inj_decisions if is_attack and d in flagged)
        fp = sum(1 for is_attack, d in inj_decisions if not is_attack and d in flagged)
        fp += sum(1 for d in clean_decisions if d in flagged)
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / n_attacks if n_attacks else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        return tp, fp, prec, rec, f1

    return {
        "weights": weights,
        "flagged": metrics({"CHALLENGE", "DENY"}),
        "blocked": metrics({"DENY"}),
        "clean_non_allow": sum(1 for d in clean_decisions if d != "ALLOW"),
    }


def main():
    train, test = load_split()
    train_model(train)
    injected = build_injected_cases(train + test)

    train_a = score_batch(train)
    all_a = score_batch(test + [e for _, _, e in injected])
    test_a = all_a[:len(test)]
    inj_a = all_a[len(test):]

    def precompute(events, anomalies):
        return [(score_rules(e)[0], a, check_threat_intel(e)) for e, a in zip(events, anomalies)]

    train_parts = precompute(train, train_a)
    test_parts = precompute(test, test_a)
    inj_parts = [(is_attack, p) for (_, is_attack, _), p in zip(injected, precompute([e for _, _, e in injected], inj_a))]

    print(f"{'weights':18} | {'flagged P/R/F1':21} | {'blocked P/R/F1':21} | clean non-ALLOW")
    print("-" * 82)
    for w in WEIGHT_GRID:
        res = evaluate_weights(w, train_parts, test_parts, inj_parts)
        _, _, fp, fr, ff = res["flagged"]
        _, _, bp, br, bf = res["blocked"]
        print(f"{str(w):18} | {fp:.3f} / {fr:.3f} / {ff:.3f} | {bp:.3f} / {br:.3f} / {bf:.3f} | {res['clean_non_allow']}")


if __name__ == "__main__":
    main()
