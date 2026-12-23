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

    def test_redact_secrets_masks_env_prefixed_json_and_bare_assignments(self) -> None:
        raw = "\n".join(
            [
                "MY_SERVICE_API_KEY=Xk9pL2mQ7vR4tW8zB1nC6yD3",
                "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                'DATABASE_PASSWORD="P4ssw0rdValueWithHighEntropy99"',
                '{"api_key":"Ab3Cd5Ef7Gh9Ij1Kl3Mn5Op7Qr","password":"Zy9Xw7Vu5Ts3Rq1Po9Nm7Lk5Ji"}',
                "api_key: Qw8Er6Ty4Ui2Op0As9Df7Gh5Jk",
                "GITHUB_TOKEN=ghp_1234567890abcdef1234567890abcdef1234",
                "tokenizer_model=claude-3-5-sonnet-20241022",
                "public_key=Mn9Pq7Rs5Tu3Vw1Xy8Za6Bc4De",
                "MY_API_KEY=your_lowercase_placeholder_key_value",
            ]
        )
        report = redact_secrets(raw)
        self.assertGreaterEqual(report.redactions_count, 7)
        for leaked in (
            "Xk9pL2mQ7vR4tW8zB1nC6yD3",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "P4ssw0rdValueWithHighEntropy99",
            "Ab3Cd5Ef7Gh9Ij1Kl3Mn5Op7Qr",
            "Zy9Xw7Vu5Ts3Rq1Po9Nm7Lk5Ji",
            "Qw8Er6Ty4Ui2Op0As9Df7Gh5Jk",
            "ghp_1234567890",
        ):
            self.assertNotIn(leaked, report.text)
        self.assertIn("[REDACTED:high_entropy_secret]", report.text)
        self.assertIn("[REDACTED:github_token]", report.text)
        self.assertIn("high_entropy_secret", report.redacted_types)
        self.assertIn("tokenizer_model=claude-3-5-sonnet-20241022", report.text)
        self.assertIn("public_key=Mn9Pq7Rs5Tu3Vw1Xy8Za6Bc4De", report.text)
        self.assertIn("MY_API_KEY=your_lowercase_placeholder_key_value", report.text)

        second = redact_secrets(report.text)
        self.assertEqual(second.redactions_count, 0)
        self.assertEqual(second.text, report.text)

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
