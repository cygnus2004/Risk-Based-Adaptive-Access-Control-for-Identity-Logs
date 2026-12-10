from collections import Counter
from datetime import datetime
import math

USER_TYPE_CODES = {
    "Root": 0,
    "IAMUser": 1,
    "AssumedRole": 2,
    "AWSService": 3,
    "AWSAccount": 4,
}
def extract_hour(event):
    timestamp = event.get("event_time")
    if not timestamp:
        return 0
    try:
        return datetime.fromisoformat(str(timestamp).replace("Z", "+00:00")).hour
    except ValueError:
        return 0

def get_actor_key(event):
    return event.get("user_arn") or event.get("access_key_id") or "unknown"

def build_baseline(events):
    return {
        "total": len(events),
        "actor": Counter(get_actor_key(e) for e in events),
        "event_name": Counter(e.get("event_name") for e in events),
        "ip": Counter(e.get("source_ip") for e in events),
    }


def empty_baseline():
    """Return an empty baseline structure for incremental chunked updates."""
    return {
        "total": 0,
        "actor": Counter(),
        "event_name": Counter(),
        "ip": Counter(),
    }


def update_baseline(baseline, events):
    """Update baseline counts in-place from a chunk of events."""
    baseline["total"] += len(events)
    baseline["actor"].update(get_actor_key(e) for e in events)
    baseline["event_name"].update(e.get("event_name") for e in events)
    baseline["ip"].update(e.get("source_ip") for e in events)
    return baseline

def event_to_features(event, baseline):
    total = baseline["total"] or 1
    actor_freq = baseline["actor"].get(get_actor_key(event), 0) / total
    name_freq = baseline["event_name"].get(event.get("event_name"), 0) / total
    ip_freq = baseline["ip"].get(event.get("source_ip"), 0) / total

    is_error = 1 if event.get("error_code") else 0
    user_type_code = USER_TYPE_CODES.get(event.get("user_type"), -1)

    hour = extract_hour(event)
    hour_sin = math.sin(2 * math.pi * hour / 24)
    hour_cos = math.cos(2 * math.pi * hour / 24)

    return [hour_sin, hour_cos, actor_freq, name_freq, is_error, user_type_code]

def build_feature_table(events, baseline):
    return [event_to_features(e, baseline) for e in events]

#----------------------------TEST__BLOCK-----------------------------------

if __name__ == "__main__":
    from parser import load_events

    events = load_events("demodata.csv")
    baseline = build_baseline(events)

    for event in events[:5]:
        print(event["event_name"], "->", event_to_features(event, baseline))

    for event in events:
        if event["event_name"] == "CreateUser":
            print("CreateUser ->", event_to_features(event, baseline))
            break
