import unittest
from rules import (
    check_root_login, check_no_mfa_login, check_failed_console_login,
    check_new_user_created, check_attach_user_policy,
    check_create_access_key, check_role_policy_change, score_rules, check_log_tampering,
)

class TestRules(unittest.TestCase):
    def test_root_login(self):
        self.assertEqual(check_root_login({"event_name": "ConsoleLogin", "user_type": "Root"}), 40)
        self.assertEqual(check_root_login({"event_name": "ConsoleLogin", "user_type": "IAMUser"}), 0)
        self.assertEqual(check_root_login({"event_name": "ListBuckets", "user_type": "Root"}), 0)

    def test_no_mfa_login(self):
        self.assertEqual(check_no_mfa_login({"event_name": "ConsoleLogin", "mfa_used": "No", "console_login_result": "Success"}), 25)
        self.assertEqual(check_no_mfa_login({"event_name": "ConsoleLogin", "mfa_used": "No", "console_login_result": "Failure"}), 0)
        self.assertEqual(check_no_mfa_login({"event_name": "ConsoleLogin", "mfa_used": None, "console_login_result": "Success"}), 0)

    def test_failed_console_login(self):
        self.assertEqual(check_failed_console_login({"event_name": "ConsoleLogin", "console_login_result": "Failure"}), 20)
        self.assertEqual(check_failed_console_login({"event_name": "ConsoleLogin", "console_login_result": "Success"}), 0)

    def test_new_user(self):
        self.assertEqual(check_new_user_created({"event_name": "CreateUser", "user_type": "AssumedRole"}), 35)
        self.assertEqual(check_new_user_created({"event_name": "CreateUser", "user_type": "IAMUser"}), 10)
        self.assertEqual(check_new_user_created({"event_name": "DeleteUser", "user_type": "Root"}), 0)

    def test_attach_user_policy(self):
        self.assertEqual(check_attach_user_policy({"event_name": "AttachUserPolicy", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}), 30)
        self.assertEqual(check_attach_user_policy({"event_name": "AttachUserPolicy", "policy_arn": "arn:aws:iam::aws:policy/SecurityAudit"}), 10)
        self.assertEqual(check_attach_user_policy({"event_name": "AttachUserPolicy", "policy_arn": None}), 10)

    def test_create_access_key(self):
        self.assertEqual(check_create_access_key({"event_name": "CreateAccessKey"}), 25)
        self.assertEqual(check_create_access_key({"event_name": "DeleteAccessKey"}), 0)

    def test_role_policy_change(self):
        self.assertEqual(check_role_policy_change({"event_name": "AttachRolePolicy"}), 20)
        self.assertEqual(check_role_policy_change({"event_name": "CreatePolicyVersion"}), 20)
        self.assertEqual(check_role_policy_change({"event_name": "AttachUserPolicy"}), 0)

    def test_score_rules(self):
        total, reasons = score_rules({"event_name": "ConsoleLogin", "user_type": "Root", "mfa_used": "Yes", "console_login_result": "Success"})
        self.assertEqual(total, 40)
        self.assertEqual(reasons, ["root_login"])

    def test_log_tampering(self):
        self.assertEqual(check_log_tampering({"event_name": "StopLogging"}), 40)
        self.assertEqual(check_log_tampering({"event_name": "DeleteTrail"}), 40)
        self.assertEqual(check_log_tampering({"event_name": "UpdateTrail"}), 25)
        self.assertEqual(check_log_tampering({"event_name": "StartLogging"}), 0)

if __name__ == "__main__":
    unittest.main()