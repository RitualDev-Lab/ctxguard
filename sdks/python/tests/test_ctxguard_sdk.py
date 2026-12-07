import hashlib
import hmac
import json
import tempfile
import unittest
from pathlib import Path

from ctxguard import align_prompt_payload, redact_secrets, verify_audit_chain


class CtxGuardSdkTests(unittest.TestCase):
    def test_redact_secrets_masks_multiple_providers(self) -> None:
        raw = "AWS=AKIAIOSFODNN7EXAMPLE GH=ghp_1234567890abcdef1234567890abcdef1234"
        report = redact_secrets(raw)
        self.assertEqual(report.redactions_count, 2)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", report.text)
        self.assertNotIn("ghp_1234567890", report.text)
        self.assertIn("[REDACTED:aws_access_key]", report.text)
        self.assertIn("[REDACTED:github_token]", report.text)

    def test_align_prompt_payload_sorts_tools_and_injects_breakpoints(self) -> None:
        payload = {
            "system": "System instructions for enterprise engineering workflows. " * 10,
            "tools": [
                {"name": "z_tool", "input_schema": {"type": "object"}},
                {"name": "a_tool", "input_schema": {"type": "object"}},
            ],
            "messages": [{"role": "user", "content": "Authorization: Bearer supersecrettokenvalue12345"}],
        }
        aligned, stats = align_prompt_payload(payload)
        self.assertEqual([t["name"] for t in aligned["tools"]], ["a_tool", "z_tool"])
        self.assertIn("cache_control", aligned["tools"][1])
        self.assertGreaterEqual(stats["breakpoints_injected"], 2)
        self.assertEqual(stats["redactions_count"], 1)

    def test_verify_audit_chain_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit_file = Path(tmp) / "audit.jsonl"
            secret = "test-hmac-secret"
            prev = "0" * 64
            canonical = f"1|2026-12-07T00:00:00Z|alice|s1|read_file|app.py|allow|0|100|30|{prev}"
            mac = hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
            entry = {
                "seq": 1,
                "timestamp": "2026-12-07T00:00:00Z",
                "actor": "alice",
                "session_id": "s1",
                "action": "read_file",
                "target": "app.py",
                "decision": "allow",
                "redactions_count": 0,
                "raw_tokens": 100,
                "kept_tokens": 30,
                "prev_hash": prev,
                "entry_hmac": mac,
            }
            audit_file.write_text(json.dumps(entry) + "\n", encoding="utf-8")
            ok_res = verify_audit_chain(audit_file, secret=secret)
            self.assertTrue(ok_res["valid"])

            entry["kept_tokens"] = 1
            audit_file.write_text(json.dumps(entry) + "\n", encoding="utf-8")
            bad_res = verify_audit_chain(audit_file, secret=secret)
            self.assertFalse(bad_res["valid"])
            self.assertEqual(bad_res["broken_seq"], 1)


if __name__ == "__main__":
    unittest.main()
