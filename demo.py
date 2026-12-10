import csv
import os
import subprocess
import sys
import time
from collections import Counter

from pipeline import load_split, fit, process_event
from anomaly import score_batch
from pep import enforce_decision
from rules import score_rules
from threat_intel import check_threat_intel

print("Loading data and training model, please wait...")
train, test = load_split()
system = fit(train)
print("Ready.")

base_by_type = {}
for e in train + test:
    base_by_type.setdefault(e["user_type"], e)

SCENARIOS = {
    "1": ("Root console login", "Root", {"event_name": "ConsoleLogin", "console_login_result": "Success"}),
    "2": ("Console login without MFA", "IAMUser", {"event_name": "ConsoleLogin", "mfa_used": "No", "console_login_result": "Success"}),
    "3": ("Admin policy attached", "IAMUser", {"event_name": "AttachUserPolicy", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
    "4": ("CloudTrail logging stopped", "IAMUser", {"event_name": "StopLogging"}),
    "5": ("Request from blocklisted IP", "IAMUser", {"event_name": "DescribeInstances", "source_ip": "203.0.113.50"}),
    "6": ("Normal read-only activity", "IAMUser", {"event_name": "ListUsers"}),
}

def make_event(user_type, changes):
    e = dict(base_by_type[user_type])
    e.update({"mfa_used": None, "console_login_result": None, "policy_arn": None, "error_code": None})
    e.update(changes)
    e["event_id"] = "DEMO-" + str(time.time())
    return e

def show_summary():
    print(f"identity events : {len(train) + len(test)}")
    print(f"train / test    : {len(train)} / {len(test)}  (split by time)")
    print(f"cutoffs         : CHALLENGE >= {system['challenge_t']:.2f}   DENY >= {system['deny_t']:.2f}")

def run_batch():
    scores = score_batch(test)
    counts = Counter()
    for e, a in zip(test, scores):
        counts[process_event(e, system, anomaly_score=a)["decision"]] += 1
    print(dict(counts))

def run_live():
    stream = (test[:6] + [make_event(*SCENARIOS["1"][1:]), make_event(*SCENARIOS["4"][1:])]
              + test[6:12] + [make_event(*SCENARIOS["5"][1:])] + test[12:16])
    for e in stream:
        r = process_event(e, system)
        print(f"{e['event_name']:26} risk {r['risk']:6}  {r['decision']:10} {r['reasons']}")
        if r["decision"] != "ALLOW":
            enforce_decision(e, r["risk"], r["decision"],  reasons=r["reasons"], rule_score=r["rule_score"], anomaly_score=r["anomaly"], threat_score=r["threat_score"], dominant_signal=r["dominant_signal"],)
        time.sleep(0.4)

def run_scenario():
    for key, (label, _, _) in SCENARIOS.items():
        print(f"  {key}. {label}")
    key = input("Scenario: ").strip()
    if key not in SCENARIOS:
        return
    event = make_event(*SCENARIOS[key][1:])
    r = process_event(event, system)
    rule_score, _ = score_rules(event)
    threat = check_threat_intel(event)
    print(f"rule score {rule_score}  anomaly {r['anomaly']}  threat {threat}")
    print(f"risk = 0.4*{rule_score} + 0.3*{r['anomaly']} + 0.3*{threat} = {r['risk']}")
    print(f"reasons: {r['reasons']}")
    print(f"decision: {r['decision']}")

def run_validation():
    subprocess.run([sys.executable, "validation.py"])

def show_log():
    if not os.path.isfile("incident_log.csv"):
        print("No incidents logged yet.")
        return
    with open("incident_log.csv", newline="") as f:
        rows = list(csv.DictReader(f))
    for r in rows[-10:]:
        print(r["event_time"], r["event_name"], r["risk_score"], r["decision"], r["mock_action"])
    print(f"({len(rows)} rows total)")

MENU = """
==== Cloud Identity Risk Engine ====
1. Pipeline summary
2. Batch run (test period)
3. Live stream simulation
4. Score one scenario
5. Injected-attack validation
6. Show incident log
0. Exit"""

ACTIONS = {"1": show_summary, "2": run_batch, "3": run_live,
           "4": run_scenario, "5": run_validation, "6": show_log}

while True:
    print(MENU)
    choice = input("Choose: ").strip()
    if choice == "0":
        break
    action = ACTIONS.get(choice)
    if action:
        action()
    else:
        print("Invalid choice.")