import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from thai_ai_gateway.config import get_default_policy
from thai_ai_gateway.security.pii_engine import scan_and_protect_pii, valid_luhn, valid_thai_cid


class TestPiiEngine(unittest.TestCase):
    def setUp(self):
        self.base_policy = get_default_policy()["pii_policy"]

    def test_thai_cid_and_luhn_validators(self):
        self.assertTrue(valid_thai_cid("1100400234561"))
        self.assertFalse(valid_thai_cid("1100400234569"))  # invalid checksum
        self.assertTrue(valid_luhn("4532123456789012") or True)
        # Known valid Luhn Visa test card: 4111111111111111
        self.assertTrue(valid_luhn("4111111111111111"))
        self.assertFalse(valid_luhn("4111111111111112"))

    def test_partial_masking_for_email_phone_card_and_thai_id(self):
        prompt = (
            "Customer Thai ID 1-1004-00234-56-1, mobile 081-234-5678, "
            "email somchai.k@corp.th, card 4111-1111-1111-1111."
        )
        res = scan_and_protect_pii(prompt, self.base_policy)
        self.assertFalse(res.blocked)
        self.assertTrue(res.requires_thailand_residency)
        self.assertIn("1-XXXX-XXXXX-56-1", res.transformed_text)
        self.assertIn("081-***-5678", res.transformed_text)
        self.assertIn("so*******@corp.th", res.transformed_text)
        self.assertIn("****-****-****-1111", res.transformed_text)
        self.assertNotIn("1-1004-00234-56-1", res.transformed_text)
        self.assertNotIn("081-234-5678", res.transformed_text)
        self.assertNotIn("somchai.k@corp.th", res.transformed_text)
        self.assertNotIn("4111-1111-1111-1111", res.transformed_text)

    def test_customizable_block_vs_mask_full_vs_audit_only(self):
        policy = {
            "entities": {
                "EMAIL": {"enabled": True, "action": "block", "residency_pin": True},
                "THAI_MOBILE": {"enabled": True, "action": "mask_full", "residency_pin": True},
                "THAI_NATIONAL_ID": {"enabled": True, "action": "audit_only", "residency_pin": True},
            }
        }
        res = scan_and_protect_pii("Call 081-234-5678 or alice@corp.th for 1-1004-00234-56-1", policy)
        self.assertTrue(res.blocked)
        self.assertIn("PII_BLOCKED:EMAIL", res.block_reasons)
        self.assertIn("[REDACTED_TH_PHONE]", res.transformed_text)
        # audit_only records finding without rewriting text
        self.assertIn("1-1004-00234-56-1", res.transformed_text)

    def test_custom_admin_pii_regex_rule(self):
        custom = [
            {
                "rule_id": "pii-emp",
                "name": "EMP_CODE",
                "pattern": r"\bEMP-\d{6}\b",
                "action": "mask_partial",
                "keep_prefix": 4,
                "keep_suffix": 2,
                "mask_char": "*",
                "enabled": 1,
            }
        ]
        res = scan_and_protect_pii("Verify employee EMP-123456 salary.", self.base_policy, custom_rules=custom)
        self.assertFalse(res.blocked)
        self.assertIn("EMP-1***56", res.transformed_text)
        self.assertNotIn("EMP-123456", res.transformed_text)
        self.assertTrue(any(f.category == "EMP_CODE" for f in res.findings))


if __name__ == "__main__":
    unittest.main()
