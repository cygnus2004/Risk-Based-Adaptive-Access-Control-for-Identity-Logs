from parser import load_events
from collections import Counter

"""events = load_events("demodata.csv")

fields_to_check = [
    "event_id", "event_time", "event_name", "event_source", "event_type",
    "event_version", "aws_region", "recipient_account_id",
    "user_type", "user_principal_id", "user_arn", "user_account_id",
    "user_name", "access_key_id", "invoked_by",
    "session_issuer_type", "session_issuer_arn", "session_issuer_username",
    "mfa_authenticated", "session_creation_date",
    "mfa_used", "mfa_type", "console_login_result", "check_mfa",
    "source_ip", "user_agent",
    "error_code", "error_message", "read_only", "resources",
    "target_user_name", "policy_arn", "policy_document", "role_name",
    "assume_role_policy_document", "response_role_arn", "response_user_arn",
    "response_access_key_id", "response_access_key_status", "duration_seconds",
]

for field in fields_to_check:
    counts = Counter(e[field] for e in events)
    # only show the top 10 most common values -- some fields (like event_id,
    # policy_document) have thousands of unique values and would flood the output
    top_values = counts.most_common(10)
    total_populated = sum(v for k, v in counts.items() if k is not None)

    print(f"\n{field}  (non-None: {total_populated}, unique values: {len(counts)})")
    for value, count in top_values:
        display_value = str(value)
        if len(display_value) > 60:
            display_value = display_value[:60] + "..."
        print(f"    {display_value!r}: {count}")

events = load_events("demodata.csv")
event_name_counts = Counter(e["event_name"] for e in events)

target_events = ["CreateUser", "DeleteUser", "AttachUserPolicy", "PutUserPolicy",
                  "CreateAccessKey", "DeleteAccessKey", "StopLogging", "DeleteTrail",
                  "UpdateTrail"]

for name in target_events:
    print(f"{name}: {event_name_counts.get(name, 0)}")"""

"""events = load_events("demodata.csv")
create_user_events = [e for e in events if e["event_name"] == "CreateUser"]

print(f"Total CreateUser events: {len(create_user_events)}")
print("\nWho created these users (user_type):")
print(Counter(e["user_type"] for e in create_user_events))

print("\nWere any created via an assumed role specifically?")
for e in create_user_events:
    if e["user_type"] == "AssumedRole":
        print(f"  -> Created by role: {e.get('session_issuer_arn')}, target user: {e.get('target_user_name')}, time: {e.get('event_time')}")"""

events = load_events("demodata.csv")

attach_events = [e for e in events if e ["event_name"] == "AttachUserPolicy"]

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