from parser import load_events
from rules import check_new_user_created, check_attach_user_policy

if __name__ == "__main__":
    events = load_events("demodata.csv")

    # CreateUser breakdown
    create_user_events = [e for e in events if e["event_name"] == "CreateUser"]
    baseline = sum(1 for e in create_user_events if check_new_user_created(e) == 10)
    elevated = sum(1 for e in create_user_events if check_new_user_created(e) == 35)
    print(f"CreateUser total: {len(create_user_events)} | baseline (10): {baseline} | elevated (35): {elevated}")

    # AttachUserPolicy breakdown
    attach_events = [e for e in events if e["event_name"] == "AttachUserPolicy"]
    baseline_a = sum(1 for e in attach_events if check_attach_user_policy(e) == 10)
    elevated_a = sum(1 for e in attach_events if check_attach_user_policy(e) == 30)
    print(f"AttachUserPolicy total: {len(attach_events)} | baseline (10): {baseline_a} | elevated (30): {elevated_a}")