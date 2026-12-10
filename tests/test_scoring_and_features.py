import os
import tempfile
import unittest
from anomaly import check_anomaly, load_state, save_state, train_model_from_files
from features import build_baseline, event_to_features, extract_hour
from filters import is_identity_event
from rules import score_rules
from scoring import calculate_risk_score
from threat_intel import check_threat_intel


class TestScoringAndFeatures(unittest.TestCase):
    def test_default_weights_and_rule_cap(self):
        self.assertEqual(calculate_risk_score(40, 0, 0), 16.0)
        self.assertEqual(calculate_risk_score(200, 0, 0), 40.0)
        self.assertEqual(calculate_risk_score(50, 50, 80), 59.0)

    def test_custom_weights(self):
        self.assertEqual(calculate_risk_score(50, 20, 10, weights=(0.5, 0.3, 0.2)), 33.0)

    def test_event_to_features_shape_and_values(self):
        events = [
            {
                "event_time": "2026-12-01T12:00:00Z",
                "user_arn": "arn:aws:iam::123:user/alice",
                "access_key_id": None,
                "event_name": "ListUsers",
                "source_ip": "1.2.3.4",
                "error_code": None,
                "user_type": "IAMUser",
            },
            {
                "event_time": "2026-12-01T00:00:00Z",
                "user_arn": None,
                "access_key_id": "AKIA123",
                "event_name": "ConsoleLogin",
                "source_ip": "5.6.7.8",
                "error_code": "AccessDenied",
                "user_type": "UnknownType",
            },
        ]
        baseline = build_baseline(events)
        f0 = event_to_features(events[0], baseline)
        f1 = event_to_features(events[1], baseline)

        self.assertEqual(len(f0), 6)
        self.assertEqual(f0[4], 0)   # is_error == 0
        self.assertEqual(f0[5], 1)   # IAMUser == 1
        self.assertEqual(f1[4], 1)   # is_error == 1
        self.assertEqual(f1[5], -1)  # unknown user_type == -1

    def test_threat_intel_hit_and_miss(self):
        self.assertEqual(check_threat_intel({"source_ip": "203.0.113.50"}), 80)
        self.assertEqual(check_threat_intel({"source_ip": "1.2.3.4"}), 0)

    def test_train_from_files_and_save_load_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = os.path.join(tmp, "sample.csv")
            model_path = os.path.join(tmp, "model.joblib")
            with open(csv_path, "w", encoding="utf-8") as f:
                f.write("eventID,eventTime,eventName,userIdentity.type,userIdentity.arn,sourceIPAddress,errorCode\n")
                for i in range(6):
                    f.write(f"id{i},2026-12-01T10:00:00Z,ListUsers,IAMUser,arn:aws:iam::1:user/a,1.2.3.4,\n")

            scores = train_model_from_files([csv_path], n_estimators=10, max_samples=4, n_jobs=1)
            self.assertEqual(len(scores), 6)

            save_state(model_path, extra={"challenge_t": 15.0, "deny_t": 20.0})
            loaded_sys = load_state(model_path)
            self.assertEqual(loaded_sys["challenge_t"], 15.0)
            score = check_anomaly({
                "event_time": "2026-12-01T10:00:00Z",
                "user_arn": "arn:aws:iam::1:user/a",
                "access_key_id": None,
                "event_name": "ListUsers",
                "source_ip": "1.2.3.4",
                "error_code": None,
                "user_type": "IAMUser",
            })
            self.assertGreaterEqual(score, 0.0)
            self.assertLessEqual(score, 100.0)

    def test_malformed_and_missing_fields_edge_cases(self):
        self.assertEqual(extract_hour({"event_time": None}), 0)
        self.assertEqual(extract_hour({"event_time": ""}), 0)
        self.assertEqual(extract_hour({"event_time": "not-a-timestamp"}), 0)
        self.assertEqual(extract_hour({"event_time": "2026-12-01T14:30:00.123Z"}), 14)

        self.assertEqual(score_rules({}), (0, []))
        self.assertFalse(is_identity_event({}))

        baseline = build_baseline([{}])
        feats = event_to_features({}, baseline)
        self.assertEqual(len(feats), 6)


if __name__ == "__main__":
    unittest.main()
