IDENTIFY_USER_TYPES = {"Root", "IAMUser", "AssumedRole"}

def is_identity_event(event):
    return event.get("user_type") in IDENTIFY_USER_TYPES
