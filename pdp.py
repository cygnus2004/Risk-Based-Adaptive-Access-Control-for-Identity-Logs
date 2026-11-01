import numpy as np

#Challenge_At = 95
#Deny_at = 24.0
#
#"""
#these 5% (challenge) and 1% (deny) are the 
#cutoffs that can be reviewed
#
#"""

Challenge_percentile = 95
Deny_percentile = 99

def calibrate(risk_scores, challenge_pct=Challenge_percentile, deny_pct=Deny_percentile):
    challenge_t = float(np.percentile(risk_scores, challenge_pct))
    deny_t = float(np.percentile(risk_scores, deny_pct))
    return challenge_t, deny_t

def make_decision(risk_score, has_evidence, challenge_t, deny_t):
    if has_evidence and risk_score >= deny_t:
        return "DENY"
    if risk_score >= challenge_t or has_evidence:
        return "CHALLENGE"
    return "ALLOW"