import csv
import os
import random
from collections import defaultdict

import pandas as pd

from parser import COLUMN_MAP

LOGS_DIR = os.path.join("..", "flaws_cloudtrail_logs")
REFINED_FILES = [os.path.join(LOGS_DIR, f"flaws_cloudtrail{i:02d}_refined.csv") for i in range(20)]
OUTPUT_CSV = "practical_dataset.csv"

RAW_COLS = list(COLUMN_MAP.keys())
IDENTITY_TYPES = {"Root", "IAMUser", "AssumedRole"}

# scenario: (user_type, count, overrides_list, is_attack)
SCENARIOS = {
    "ctrl_login_with_mfa": (
        "IAMUser", 20,
        [{"eventName": "ConsoleLogin", "additionalEventData.MFAUsed": "Yes", "responseElements.ConsoleLogin": "Success"}],
        0,
    ),
    "ctrl_list_users": ("IAMUser", 20, [{"eventName": "ListUsers"}], 0),
    "ctrl_describe": ("AssumedRole", 20, [{"eventName": "DescribeInstances"}], 0),
    "ctrl_offhour_error": (
        "IAMUser", 15,
        [
            {"eventName": "DescribeInstances", "eventTime": "2018-05-01T02:30:00Z", "errorCode": "UnauthorizedOperation"},
            {"eventName": "ListBuckets", "eventTime": "2018-05-01T03:10:00Z", "errorCode": "AccessDenied"},
        ],
        0,
    ),
    "root_login": (
        "Root", 15,
        [{"eventName": "ConsoleLogin", "responseElements.ConsoleLogin": "Success"}],
        1,
    ),
    "stop_logging": ("IAMUser", 15, [{"eventName": "StopLogging"}], 1),
    "delete_trail": ("IAMUser", 10, [{"eventName": "DeleteTrail"}], 1),
    "create_user_by_role": ("AssumedRole", 15, [{"eventName": "CreateUser"}], 1),
    "admin_policy_attach": (
        "IAMUser", 15,
        [{"eventName": "AttachUserPolicy", "requestParameters.policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}],
        1,
    ),
    "blocklisted_ip": (
        "IAMUser", 15,
        [
            {"eventName": "DescribeInstances", "sourceIPAddress": "203.0.113.50"},
            {"eventName": "ListUsers", "sourceIPAddress": "203.0.113.51"},
            {"eventName": "GetUser", "sourceIPAddress": "198.51.100.77"},
        ],
        1,
    ),
    "no_mfa_login": (
        "IAMUser", 15,
        [{"eventName": "ConsoleLogin", "additionalEventData.MFAUsed": "No", "responseElements.ConsoleLogin": "Success"}],
        1,
    ),
    "failed_console_login": (
        "IAMUser", 15,
        [{"eventName": "ConsoleLogin", "responseElements.ConsoleLogin": "Failure"}],
        1,
    ),
    "create_access_key": ("IAMUser", 15, [{"eventName": "CreateAccessKey"}], 1),
    "role_policy_change": (
        "AssumedRole", 15,
        [{"eventName": "AttachRolePolicy"}, {"eventName": "CreatePolicyVersion"}],
        1,
    ),
    "update_trail": ("IAMUser", 15, [{"eventName": "UpdateTrail"}], 1),
    "anomaly_only_unseen": (
        "Root", 15,
        [
            {
                "eventName": "PutBucketPolicy",
                "userIdentity.arn": "arn:aws:iam::999999999999:root",
                "sourceIPAddress": "192.0.2.99",
                "eventTime": "2018-05-01T03:15:00Z",
                "errorCode": "AccessDenied",
            },
            {
                "eventName": "GetSecretValue",
                "userIdentity.arn": "arn:aws:iam::888888888888:root",
                "sourceIPAddress": "192.0.2.150",
                "eventTime": "2018-05-01T02:45:00Z",
                "errorCode": "AccessDenied",
            },
        ],
        1,
    ),
}


def _sample_pool(per_file=250, seed=42):
    rng = random.Random(seed)
    by_type = defaultdict(list)
    bg_rows = []
    for path in REFINED_FILES:
        df = pd.read_csv(path, dtype=str, low_memory=False)
        df = df[df["userIdentity.type"].isin(IDENTITY_TYPES)]
        sample_df = df.sample(n=min(per_file, len(df)), random_state=seed)
        records = sample_df.fillna("").to_dict(orient="records")
        for r in records:
            by_type[r.get("userIdentity.type")].append(r)
        bg_rows.extend(rng.sample(records, min(15, len(records))))
    return by_type, bg_rows


def generate(output_csv=OUTPUT_CSV, seed=42):
    rng = random.Random(seed)
    by_type, bg_rows = _sample_pool(per_file=250, seed=seed)

    rows = []
    for i, base in enumerate(bg_rows):
        row = {c: base.get(c, "") for c in RAW_COLS}
        row["eventID"] = f"PRACTICAL-bg-{i}"
        row["scenario"] = "bg_normal"
        row["expected_is_attack"] = "0"
        rows.append(row)

    for scenario, (user_type, count, options, is_attack) in SCENARIOS.items():
        pool = by_type[user_type]
        for i in range(count):
            base = rng.choice(pool)
            row = {c: base.get(c, "") for c in RAW_COLS}
            row["additionalEventData.MFAUsed"] = ""
            row["responseElements.ConsoleLogin"] = ""
            row["requestParameters.policyArn"] = ""
            row["errorCode"] = ""
            row.update(rng.choice(options))
            row["eventID"] = f"PRACTICAL-{scenario}-{i}"
            row["scenario"] = scenario
            row["expected_is_attack"] = str(is_attack)
            rows.append(row)

    rng.shuffle(rows)
    fieldnames = RAW_COLS + ["scenario", "expected_is_attack"]
    with open(output_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    n_attacks = sum(1 for r in rows if r["expected_is_attack"] == "1")
    print(f"Generated {output_csv}: {len(rows)} events ({n_attacks} attacks, {len(rows) - n_attacks} benign)")
    return output_csv


if __name__ == "__main__":
    generate()
