def calculate_risk_score(rule_score,anomaly_score,threat_score):
    rule_score = min(rule_score, 100)
    total = (0.4 * rule_score) + (0.3 * anomaly_score) + (0.3 * threat_score)
    return round(total, 2)

if __name__=="__main__":
    print(calculate_risk_score(40, 0, 0))
    print(calculate_risk_score(0, 0, 0))
    print(calculate_risk_score(200, 0, 0))