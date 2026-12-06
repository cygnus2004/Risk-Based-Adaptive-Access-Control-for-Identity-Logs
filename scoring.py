DEFAULT_WEIGHTS = (0.4, 0.3, 0.3)

def calculate_risk_score(rule_score,anomaly_score,threat_score, weights=DEFAULT_WEIGHTS):
    w_rule, w_anomaly, w_threats = weights
    rule_score = min(rule_score, 100)
    total = (w_rule * rule_score) + (w_anomaly * anomaly_score) + (w_threats * threat_score)
    return round(total, 2)

if __name__=="__main__":
    print(calculate_risk_score(40, 0, 0))
    print(calculate_risk_score(0, 0, 0))
    print(calculate_risk_score(200, 0, 0))