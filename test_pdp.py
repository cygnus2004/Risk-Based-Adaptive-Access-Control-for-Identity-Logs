import unittest
from pdp import make_decision


class TestPDP(unittest.TestCase):
    def test_allow_below_threshold_no_evidence(self):
        self.assertEqual(make_decision(10.0, False, 17.86, 22.36), "ALLOW")

    def test_challenge_at_or_above_challenge_threshold(self):
        self.assertEqual(make_decision(18.0, False, 17.86, 22.36), "CHALLENGE")

    def test_challenge_with_mid_rule_evidence_below_deny(self):
        self.assertEqual(make_decision(15.0, True, 17.86, 22.36, rule_score=20), "CHALLENGE")

    def test_deny_with_evidence_at_or_above_deny_threshold(self):
        self.assertEqual(make_decision(23.0, True, 17.86, 22.36, rule_score=20), "DENY")

    def test_deny_on_rule_severity_floor_even_with_low_risk(self):
        self.assertEqual(make_decision(12.0, True, 17.86, 22.36, rule_score=30), "DENY")
        self.assertEqual(make_decision(16.0, True, 17.86, 22.36, rule_score=40), "DENY")

    def test_deny_on_threat_severity_floor_even_with_low_risk(self):
        self.assertEqual(make_decision(12.0, True, 17.86, 22.36, threat_score=80), "DENY")


if __name__ == "__main__":
    unittest.main()
