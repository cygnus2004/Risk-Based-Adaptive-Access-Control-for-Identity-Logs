import random
from collections import defaultdict
from pipeline import load_split, fit, process_event
from anomaly import score_batch

random.seed(42)
N_PER_TYPE = 5

train, test = load_split()
system = fit(train)

by_type = defaultdict(list)
for e in train + test:
    by_type[e["user_type"]].append(e)

# label: (user_type to copy from, field overrides, is_attack)
CASES = {
    "root_login":           ("Root",        {"event_name": "ConsoleLogin", "console_login_result": "Success"}, True),
    "no_mfa_login":         ("IAMUser",     {"event_name": "ConsoleLogin", "mfa_used": "No", "console_login_result": "Success"}, True),
    "failed_console_login": ("IAMUser",     {"event_name": "ConsoleLogin", "console_login_result": "Failure"}, True),
    "create_user_by_role":  ("AssumedRole", {"event_name": "CreateUser"}, True),
    "admin_policy_attach":  ("IAMUser",     {"event_name": "AttachUserPolicy", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}, True),
    "create_access_key":    ("IAMUser",     {"event_name": "CreateAccessKey"}, True),
    "role_policy_change":   ("AssumedRole", {"event_name": "AttachRolePolicy"}, True),
    "blocklisted_ip":       ("IAMUser",     {"event_name": "DescribeInstances", "source_ip": "203.0.113.50"}, True),
    "stop_logging":         ("IAMUser",     {"event_name": "StopLogging"}, True),
    "ctrl_login_with_mfa":  ("IAMUser",     {"event_name": "ConsoleLogin", "mfa_used": "Yes", "console_login_result": "Success"}, False),
    "ctrl_list_users":      ("IAMUser",     {"event_name": "ListUsers"}, False),
    "ctrl_describe":        ("AssumedRole", {"event_name": "DescribeInstances"}, False),
    "update_trail":         ("IAMUser",     {"event_name": "UpdateTrail"}, True),
    "anomaly_only_unseen":  ("Root",        {"event_name": "PutBucketPolicy", "user_arn": "arn:aws:iam::999999999999:root", "source_ip": "192.0.2.99", "event_time": "2018-04-17T03:15:00Z", "error_code": "AccessDenied",},True,),
}

injected = []   # (label, is_attack, event)
for label, (user_type, changes, is_attack) in CASES.items():
    for i in range(N_PER_TYPE):
        e = dict(random.choice(by_type[user_type]))
        e.update({"mfa_used": None, "console_login_result": None, "policy_arn": None,
                  "error_code": None})
        e.update(changes)
        e["event_id"] = f"INJECTED-{label}-{i}"
        injected.append((label, is_attack, e))

all_events = test + [e for _, _, e in injected]
scores = score_batch(all_events)

clean_results = [
    process_event(e, system, anomaly_score=a, update_window=True)
    for e,a in zip(test, scores[:len(test)])
]
inj_results = [
    process_event(e, system, anomaly_score=a, update_window=False)
    for e, a in zip([e for _, _, e in injected], scores[len(test):])
]

print("\nper case (decisions out of", N_PER_TYPE, ")")
for label in CASES:
    decisions = [r["decision"] for (l, _, _), r in zip(injected, inj_results) if l == label]
    print(f"  {label:22} DENY {decisions.count('DENY')}  CHALLENGE {decisions.count('CHALLENGE')}  ALLOW {decisions.count('ALLOW')}")

n_attacks = sum(1 for _, is_attack, _ in injected if is_attack)

def report(name, flagged):
    tp = sum(1 for (_, is_attack, _), r in zip(injected, inj_results) if is_attack and r["decision"] in flagged)
    fp_ctrl = sum(1 for (_, is_attack, _), r in zip(injected, inj_results) if not is_attack and r["decision"] in flagged)
    fp_clean = sum(1 for r in clean_results if r["decision"] in flagged)
    fp = fp_ctrl + fp_clean
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / n_attacks
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
    print(f"\n{name}: caught {tp}/{n_attacks}  false alarms {fp}  precision {precision:.3f}  recall {recall:.3f}  F1 {f1:.3f}")

report("flagged = CHALLENGE or DENY", {"CHALLENGE", "DENY"})
report("blocked = DENY only        ", {"DENY"})
print(f"\nclean test events: {len(test)}, non-ALLOW: {sum(1 for r in clean_results if r['decision'] != 'ALLOW')}")