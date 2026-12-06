import unittest
from pdp import make_decision
from collections import deque
from pipeline import process_event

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

    def _make_system(self, recalibrate_every=2):
        return {
            "challenge_t":1.0,
            "deny_t":1.0,
            "challenge_pct":95,
            "deny_pct":99,
            "window": deque([1.0,1.0,1.0,1.0], maxlen=4),
            "recalibrate_every":recalibrate_every,
            "seen":0,
        }

    def test_rolling_recalibration_updates_cutoffs(self):
        system = self._make_system(recalibrate_every=2)
        normal = {"event_id": "e1", "event_name": "ListUsers", "user_type": "IAMUser", "source_ip": "1.2.3.4"}

        process_event(normal, system, anomaly_score=50.0)
        self.assertEqual(system["seen"], 1)
        self.assertEqual(system["challenge_t"], 1.0)  # not recalibrated yet
        process_event(normal, system, anomaly_score=50.0)
        self.assertEqual(system["seen"], 2)
        self.assertGreater(system["challenge_t"], 1.0)  # recalibrated after 2 events

    def test_update_window_false_leaves_state_unchanged(self):
        system = self._make_system(recalibrate_every=1)
        normal = {"event_id": "e1", "event_name": "ListUsers", "user_type": "IAMUser", "source_ip": "1.2.3.4"}
        
        process_event(normal, system, anomaly_score=50.0, update_window=False)
        self.assertEqual(system["seen"], 0)
        self.assertEqual(list(system["window"]), [1.0, 1.0, 1.0, 1.0])
        self.assertEqual(system["challenge_t"], 1.0)

    def test_severity_floor_hit_excluded_from_window(self):
        system = self._make_system(recalibrate_every=1)
        attack = {"event_id": "a1", "event_name": "StopLogging", "user_type": "IAMUser", "source_ip": "1.2.3.4"}
        res = process_event(attack, system, anomaly_score=50.0)
        self.assertEqual(res["decision"], "DENY")
        self.assertEqual(system["seen"], 0)
        self.assertEqual(list(system["window"]), [1.0, 1.0, 1.0, 1.0])

if __name__ == "__main__":
    unittest.main()
