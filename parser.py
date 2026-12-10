import pandas as pd

csv_path = "demodata.csv"

COLUMN_MAP = {
    "eventID": "event_id",
    "eventTime": "event_time",
    "eventName": "event_name",
    "eventSource": "event_source",
    "eventType": "event_type",
    "eventVersion": "event_version",
    "awsRegion": "aws_region",
    "recipientAccountId": "recipient_account_id",

    "userIdentity.type": "user_type",
    "userIdentity.principalId": "user_principal_id",
    "userIdentity.arn": "user_arn",
    "userIdentity.accountId": "user_account_id",
    "userIdentity.userName": "user_name",
    "userIdentity.accessKeyId": "access_key_id",
    "userIdentity.invokedBy": "invoked_by",
    "userIdentity.sessionContext.sessionIssuer.type": "session_issuer_type",
    "userIdentity.sessionContext.sessionIssuer.arn": "session_issuer_arn",
    "userIdentity.sessionContext.sessionIssuer.userName": "session_issuer_username",

    "userIdentity.sessionContext.attributes.mfaAuthenticated": "mfa_authenticated",
    "userIdentity.sessionContext.attributes.creationDate": "session_creation_date",
    "additionalEventData.MFAUsed": "mfa_used",
    "additionalEventData.MfaType": "mfa_type",
    "responseElements.ConsoleLogin": "console_login_result",
    "responseElements.CheckMfa": "check_mfa",

    "sourceIPAddress": "source_ip",
    "userAgent": "user_agent",

    "errorCode": "error_code",
    "errorMessage": "error_message",
    "readOnly": "read_only",
    "resources": "resources",

    "requestParameters.userName": "target_user_name",
    "requestParameters.policyArn": "policy_arn",
    "requestParameters.policyDocument": "policy_document",
    "requestParameters.roleName": "role_name",
    "requestParameters.assumeRolePolicyDocument": "assume_role_policy_document",
    "responseElements.role.arn": "response_role_arn",
    "responseElements.user.arn": "response_user_arn",
    "responseElements.accessKey.accessKeyId": "response_access_key_id",
    "responseElements.accessKey.status": "response_access_key_status",
    "requestParameters.durationSeconds": "duration_seconds",
}

def clean_value(value):
    if pd.isna(value):
        return None
    else:
        return value

ALL_FIELDS = list(COLUMN_MAP.values())
    
def iter_events(csv_path, chunksize=50000):
    for chunk in pd.read_csv(csv_path, dtype=str, chunksize=chunksize):
        columns_present = [c for c in COLUMN_MAP if c in chunk.columns]
        chunk = chunk[columns_present].rename(
            columns={c: COLUMN_MAP[c] for c in columns_present}
        )
        for record in chunk.to_dict(orient="records"):
            yield {field: clean_value(record.get(field)) for field in ALL_FIELDS}

def load_events(csv_path):
    return list(iter_events(csv_path))

if __name__ == "__main__":
    events = load_events("demodata.csv")
    print("events loaded:", len(events))
    print(events[0])
