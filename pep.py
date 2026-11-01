import csv
import os
from datetime import datetime, timezone

LOG_FILE = "incident_log.csv"

def enforce_decision(event, risk_score, decision):
    mock_action = "NONE"
    if decision == "DENY":
        mock_action = f"Revoke access for user '{event.get('user_name') or event.get('user_type')}'"

    log_row = {
        "logged_at": datetime.now(timezone.utc).isoformat(),
        "event_id": event.get("event_id"),
        "event_time": event.get("event_time"),
        "event_name": event.get("event_name"),
        "user_type": event.get("user_type"),
        "source_ip": event.get("source_ip"),
        "risk_score": risk_score,
        "decision": decision,
        "mock_action": mock_action
    }

    file_exists = os.path.isfile(LOG_FILE)
    with open(LOG_FILE, mode="a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=log_row.keys())
        if not file_exists:
            writer.writeheader()
        writer.writerow(log_row)

    return log_row