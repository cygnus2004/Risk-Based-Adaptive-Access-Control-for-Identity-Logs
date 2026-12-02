import numpy as np

Challenge_percentile = 95
Deny_percentile = 99

RULE_DENY_FLOOR = 30
THREAT_DENY_FLOOR = 80

def calibrate(risk_scores, challenge_pct=Challenge_percentile, deny_pct=Deny_percentile):
    challenge_t = float(np.percentile(risk_scores, challenge_pct))
    deny_t = float(np.percentile(risk_scores, deny_pct))
    return challenge_t, deny_t

def make_decision(risk_score, has_evidence, challenge_t, deny_t, rule_score=0, threat_score=0):
    if rule_score >= RULE_DENY_FLOOR or threat_score >= THREAT_DENY_FLOOR:
        return "DENY"
    if has_evidence and risk_score >= deny_t:
        return "DENY"
    if risk_score >= challenge_t or has_evidence:
        return "CHALLENGE"
    return "ALLOW"