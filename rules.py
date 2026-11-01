from parser import load_events

def check_root_login(event):
    if event["event_name"] == "ConsoleLogin" and event["user_type"] == "Root":
        return 40
    return 0

def check_no_mfa_login(event):
    if (event["event_name"] == "ConsoleLogin" and event["mfa_used"]=="No" and event["console_login_result"] == "Success"):
        return 25
    return 0

def check_failed_console_login(event):
    if (event["event_name"] == "ConsoleLogin" and event["console_login_result"] == "Failure"):
        return 20
    return 0

def check_new_user_created(event):
    if event["event_name"] == "CreateUser":
        if event["user_type"] == "AssumedRole":
            return 35
        return 10
    return 0

def check_attach_user_policy(event):
    if event["event_name"] == "AttachUserPolicy":
        if event["policy_arn"] and "AdministratorAccess" in event["policy_arn"]:
            return 30
        return 10
    return 0

def check_create_access_key(event):
    if event["event_name"] == "CreateAccessKey":
        return 25
    return 0

def check_role_policy_change(event):
    if event["event_name"] in ("AttachRolePolicy", "CreatePolicyVersion"):
        return 20
    return 0

def check_log_tampering(event):
    if event["event_name"] in ("StopLogging", "DeleteTrail"):
        return 40
    if event["event_name"] == "UpdateTrail":
        return 25
    return 0

RULES = [
    ("root_login", check_root_login),
    ("no_mfa_login", check_no_mfa_login),
    ("failed_console_login", check_failed_console_login),
    ("new_user_created", check_new_user_created),
    ("attach_user_policy", check_attach_user_policy),
    ("create_access_key", check_create_access_key),
    ("role_policy_change", check_role_policy_change),
    ("log_tampering", check_log_tampering),
]

def score_rules(event):
    total = 0
    reasons = []
    for name, func in RULES:
        points = func(event)
        if points:
            total += points
            reasons.append(name)
    return total, reasons

if __name__ == "__main__":
    test_event_1 = {"event_name": "CreateUser", "user_type": "IAMUser"}
    print(check_new_user_created(test_event_1))  

    test_event_2 = {"event_name": "CreateUser", "user_type": "AssumedRole"}
    print(check_new_user_created(test_event_2))  

    test_event_3 = {"event_name": "ListBuckets", "user_type": "Root"}
    print(check_new_user_created(test_event_3))  

def check_attach_user_policy(event):
    if event["event_name"] == "AttachUserPolicy":
        if event["policy_arn"] and "AdministratorAccess" in event["policy_arn"]:
            return 30
        else:
            return 10
    else:
        return 0

if __name__ == "__main__":
    from collections import Counter
    from parser import load_events
    from filters import is_identity_event

    events = [e for e in load_events("demodata.csv") if is_identity_event(e)]
    for name, func in RULES:
        hits = [e for e in events if func(e)]
        print(f"{name:22} {len(hits):4}  {dict(Counter(e['user_type'] for e in hits))}")