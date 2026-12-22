"""Tests for V2-02-05: deterministic high-risk secret, credential & key-block detection."""

from __future__ import annotations

import json
import unittest

from traceveil.v2.contracts import (
    ConfidenceStatus,
    FindingCategory,
    InputKind,
    PolicyAction,
    Source,
    SourceOrigin,
)
from traceveil.v2.detect_secrets import (
    detect_high_risk_in_record,
    detect_high_risk_in_source,
    detect_high_risk_in_text,
    has_unclosed_high_risk_block,
)


class V20205DetectSecretsTests(unittest.TestCase):
    def test_v2_02_05_detects_each_high_risk_category_with_exact_spans_and_zero_saved_values(self):
        auth_val = "DEMO_ONLY_NOT_A_CREDENTIAL"
        bearer_val = "Bearer SYNTHETIC_BEARER_TOKEN_12345"
        pwd_val = "s3nthetic_pwd_with space!"
        sess_val = "SYNTH_SESS_998877"
        conn_val = "postgresql://demo_user@corp.example:SYNTH_DB_PASS@db.internal:5432/shop"
        jwt_val = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.SYNTHETIC_SIG_999"

        cases = [
            (
                '{"request_id":"r-17","status":504,"authorization":"' + auth_val + '"}',
                auth_val,
                FindingCategory.AUTH_HEADER,
                PolicyAction.REMOVE,
            ),
            (
                f'Authorization: "{bearer_val}"',
                bearer_val,
                FindingCategory.AUTH_HEADER,
                PolicyAction.REMOVE,
            ),
            (
                f"password='{pwd_val}' status=504",
                pwd_val,
                FindingCategory.CREDENTIAL,
                PolicyAction.REMOVE,
            ),
            (
                f"session_token={sess_val} line=42",
                sess_val,
                FindingCategory.CREDENTIAL,
                PolicyAction.REMOVE,
            ),
            (
                f"connect failed url={conn_val} retry=1",
                conn_val,
                FindingCategory.CONNECTION_STRING,
                PolicyAction.REMOVE,
            ),
            (
                f"upstream rejected token {jwt_val} at line 42",
                jwt_val,
                FindingCategory.SECRET,
                PolicyAction.REMOVE,
            ),
        ]

        for text, expected_slice, expected_cat, expected_action in cases:
            with self.subTest(category=expected_cat):
                findings = detect_high_risk_in_text(text, source=1, record=1)
                self.assertEqual(len(findings), 1, findings)
                f = findings[0]
                self.assertEqual(f.category, expected_cat)
                self.assertEqual(f.suggested_action, expected_action)
                self.assertEqual(f.confidence, ConfidenceStatus.CONFIRMED)
                self.assertIsNotNone(f.location.span)
                assert f.location.span is not None
                self.assertEqual(text[f.location.span.start : f.location.span.end], expected_slice)

                # Finding MUST NOT save or expose matched secret value anywhere.
                self.assertIsNone(f.matched_text)
                public_json = json.dumps(f.to_public_dict(), ensure_ascii=False)
                self.assertNotIn(expected_slice, public_json)
                self.assertNotIn(expected_slice, repr(f))

    def test_v2_02_05_repeated_values_quoted_values_and_newlines_all_detected(self):
        secret = "SYNTH_REPEATED_SECRET_42"
        text = (
            f'line1 password="{secret}"\r\n'
            f"line2 api_key='{secret}'\n"
            f"line3 token={secret}\n"
        )
        findings = detect_high_risk_in_text(text, source=1, record=1)
        self.assertEqual(len(findings), 3)
        slices = [text[f.location.span.start : f.location.span.end] for f in findings]  # type: ignore[union-attr]
        self.assertEqual(slices, [secret, secret, secret])
        self.assertEqual([f.location.line for f in findings], [1, 2, 3])
        for f in findings:
            self.assertEqual(f.suggested_action, PolicyAction.REMOVE)
            self.assertNotIn(secret, json.dumps(f.to_public_dict()))

    def test_v2_02_05_multiline_pem_closed_removes_full_block_and_unclosed_forces_review(self):
        closed_pem = (
            "prefix ok\n"
            "-----BEGIN PRIVATE KEY-----\n"
            "SYNTHETIC_KEY_LINE_1\n"
            "SYNTHETIC_KEY_LINE_2\n"
            "-----END PRIVATE KEY-----\n"
            "status=504\n"
        )
        closed_findings = detect_high_risk_in_text(closed_pem)
        self.assertEqual(len(closed_findings), 1)
        f = closed_findings[0]
        self.assertEqual(f.category, FindingCategory.PRIVATE_KEY)
        self.assertEqual(f.suggested_action, PolicyAction.REMOVE)
        self.assertEqual(f.confidence, ConfidenceStatus.CONFIRMED)
        assert f.location.span is not None
        captured = closed_pem[f.location.span.start : f.location.span.end]
        self.assertTrue(captured.startswith("-----BEGIN PRIVATE KEY-----"))
        self.assertTrue(captured.endswith("-----END PRIVATE KEY-----"))
        self.assertFalse(has_unclosed_high_risk_block(closed_findings))
        self.assertNotIn("SYNTHETIC_KEY_LINE_1", json.dumps(f.to_public_dict()))

        # Unclosed PEM block MUST be marked REVIEW and cannot be passed.
        unclosed_pem = (
            "prefix ok\n"
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "SYNTHETIC_TRUNCATED_KEY_DATA\n"
        )
        unclosed_findings = detect_high_risk_in_text(unclosed_pem)
        self.assertEqual(len(unclosed_findings), 1)
        uf = unclosed_findings[0]
        self.assertEqual(uf.category, FindingCategory.UNCLOSED_BLOCK)
        self.assertEqual(uf.suggested_action, PolicyAction.REVIEW)
        self.assertEqual(uf.confidence, ConfidenceStatus.NEEDS_REVIEW)
        self.assertTrue(has_unclosed_high_risk_block(unclosed_findings))
        assert uf.location.span is not None
        self.assertEqual(uf.location.span.end, len(unclosed_pem))
        self.assertNotIn("SYNTHETIC_TRUNCATED_KEY_DATA", json.dumps(uf.to_public_dict()))

    def test_v2_02_05_ordinary_errors_and_rule_documentation_are_not_flagged(self):
        clean_samples = [
            "status=504 error=TimeoutError line=42",
            '{"request_id":"r-17","status":504,"event":"TimeoutError","line":42}',
            '{"request_id":"r-17","status":504,"authorization":"[REMOVED]"}',
            "Rule guide: never paste authorization headers, password values, or private keys.",
            "HTTP 401 Unauthorized on gateway retry after 504 TimeoutError at line 42.",
            "The token bucket rate limiter returned status=429.",
        ]
        for text in clean_samples:
            with self.subTest(text=text):
                self.assertEqual(detect_high_risk_in_text(text), ())

    def test_v2_02_05_structured_record_and_source_helpers(self):
        raw_line = '{"request_id":"r-17","status":504,"authorization":"DEMO_ONLY_NOT_A_CREDENTIAL"}'
        row = json.loads(raw_line)
        rec_findings = detect_high_risk_in_record(row, raw_line, source=1, record=1, line=1)
        self.assertEqual(len(rec_findings), 1)
        assert rec_findings[0].location.span is not None
        self.assertEqual(
            raw_line[rec_findings[0].location.span.start : rec_findings[0].location.span.end],
            "DEMO_ONLY_NOT_A_CREDENTIAL",
        )

        src = Source(
            source_id=1,
            origin=SourceOrigin.PASTE,
            declared_kind=InputKind.REQUEST_JSONL,
            label="gateway",
            raw_text=raw_line + "\n",
            raw_bytes=(raw_line + "\n").encode("utf-8"),
            line_count=1,
        )
        src_findings = detect_high_risk_in_source(src)
        self.assertEqual(len(src_findings), 1)
        self.assertEqual(src_findings[0].category, FindingCategory.AUTH_HEADER)

    def test_standalone_auth_schemes_cover_short_bearer_and_generic_token_shapes(self):
        for text in ("Bearer abcd", "Basic abcd", "Token ABCDEFGH", "Digest ABCDEFGH"):
            with self.subTest(text=text):
                findings = detect_high_risk_in_text(text)
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0].category, FindingCategory.AUTH_HEADER)
                self.assertEqual(findings[0].suggested_action, PolicyAction.REMOVE)
                span = findings[0].location.span
                self.assertIsNotNone(span)
                self.assertEqual(text[span.start : span.end], text)
        self.assertEqual(detect_high_risk_in_text("the token bucket rate limiter"), ())

    def test_standalone_auth_schemes_inside_known_json_fields_are_not_skipped(self):
        cases = (
            ('{"request_id":"Bearer abcd"}', "request_id"),
            ('{"status":504,"event":"Token ABCDEFGH"}', "event"),
        )
        for raw, key in cases:
            with self.subTest(key=key):
                findings = detect_high_risk_in_record(json.loads(raw), raw)
                self.assertTrue(findings)
                self.assertEqual(findings[0].category, FindingCategory.AUTH_HEADER)


if __name__ == "__main__":
    unittest.main()
