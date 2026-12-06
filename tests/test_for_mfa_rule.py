from parser import load_events
from collections import Counter

if __name__ == "__main__":
    events = load_events("demodata.csv")

    attach_events = [e for e in events if e["event_name"] == "AttachUserPolicy"]

    print(f"Total AttachUserPolicy events: {len(attach_events)}")
    print("\nWhich policies were attached:")
    print(Counter(e["policy_arn"] for e in attach_events))

    print("\nWho performed the attachment (user_type):")
    print(Counter(e["user_type"] for e in attach_events))

    print("\nWho was the target user:")
    print(Counter(e["target_user_name"] for e in attach_events))

    for e in attach_events:
        if e["policy_arn"] is None:
            print(e["event_name"], e["target_user_name"], e.get("request_parameters"), e.get("policy_document"))