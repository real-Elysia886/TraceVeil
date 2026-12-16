"""Tests for V2-03-06: independent final-text privacy residual verification."""

from __future__ import annotations

import json
from pathlib import Path
import unittest

from traceveil.v2.candidate_parser import parse_external_candidate
from traceveil.v2.contracts import (
    ExitCode,
    FindingCategory,
    InputKind,
    Location,
    PolicyAction,
    SectionStatus,
    Source,
    SourceOrigin,
    TextSpan,
    compute_exit_code,
)
from traceveil.v2.policy import ManualAnnotation
from traceveil.v2.verify_privacy import verify_privacy_residuals


DATA_DIR = Path(__file__).resolve().parents[1] / "src/traceveil/v2/data"
CASE504_DIR = DATA_DIR / "case504"
FROZEN_MD = DATA_DIR / "demo_share_v1.md"
FROZEN_JSONL = DATA_DIR / "demo_share_v1.jsonl"
POSITIONS_504 = ((1, 1), (1, 2), (2, 1), (2, 2))


def _case504_sources() -> tuple[Source, Source]:
    gw_bytes = (CASE504_DIR / "gateway.jsonl").read_bytes()
    app_bytes = (CASE504_DIR / "app.jsonl").read_bytes()
    return (
        Source(
            source_id=1,
            origin=SourceOrigin.SYNTHETIC_DEMO,
            declared_kind=InputKind.REQUEST_JSONL,
            label="gateway",
            raw_text=gw_bytes.decode("utf-8"),
            raw_bytes=gw_bytes,
            line_count=2,
        ),
        Source(
            source_id=2,
            origin=SourceOrigin.SYNTHETIC_DEMO,
            declared_kind=InputKind.REQUEST_JSONL,
            label="app",
            raw_text=app_bytes.decode("utf-8"),
            raw_bytes=app_bytes,
            line_count=2,
        ),
    )


class V20306VerifyPrivacyTests(unittest.TestCase):
    def test_v2_03_06_clean_frozen_504_candidate_passes(self):
        sources = _case504_sources()
        parsed = parse_external_candidate(FROZEN_MD.read_bytes(), expected_positions=POSITIONS_504)
        res = verify_privacy_residuals(sources, parsed, allowed_basenames={"client.py"})
        self.assertEqual(res.status, SectionStatus.PASS)
        self.assertEqual(res.residual_hits, 0)
        self.assertEqual(res.new_high_risk_hits, 0)
        self.assertGreater(res.checked_targets, 0)

    def test_v2_03_06_catches_masked_username_title_backfill_added_field_and_json_escape(self):
        sources = _case504_sources()
        base_jsonl = FROZEN_JSONL.read_text(encoding="utf-8")
        base_md = FROZEN_MD.read_text(encoding="utf-8")

        # 1. Prefixed username masked_demo_user in message field.
        masked_user = base_jsonl.replace(
            '"file":"client.py"',
            '"file":"client.py","message":"actor=masked_demo_user"',
        ).encode("utf-8")

        # 2. Title backfilled with synthetic username (extra prose -> parser REVIEW, privacy MUST FAIL!).
        title_backfill = ("# Issue report from demo_user\n" + base_md).encode("utf-8")

        # 3. Hidden original request_id inside a newly added unexpected field.
        hidden_field = base_jsonl.replace(
            '"status":200',
            '"status":200,"debug_note":"seen r-17 here"',
        ).encode("utf-8")

        # 4. Unicode JSON-escaped original username (\u0064emo_user) in a field.
        escaped_user = base_jsonl.replace(
            '"status":200',
            '"status":200,"message":"\\u0064emo_user"',
        ).encode("utf-8")

        # 5. Newly introduced high-risk token not even present in source.
        new_secret = base_jsonl.replace(
            '"status":200',
            '"status":200,"message":"Bearer SYNTHETIC_INJECTED_TOKEN_987654"',
        ).encode("utf-8")

        cases = [
            ("masked_username", masked_user, "demo_user"),
            ("title_backfill_overrides_review", title_backfill, "demo_user"),
            ("added_field_original_req", hidden_field, "r-17"),
            ("json_escaped_username", escaped_user, "demo_user"),
            ("newly_introduced_secret", new_secret, "SYNTHETIC_INJECTED_TOKEN_987654"),
        ]

        for name, candidate_bytes, forbidden in cases:
            with self.subTest(case=name):
                parsed = parse_external_candidate(candidate_bytes, expected_positions=POSITIONS_504)
                res = verify_privacy_residuals(sources, parsed, allowed_basenames={"client.py"})
                self.assertEqual(res.status, SectionStatus.FAIL)
                # Confirm FAIL (1) dominates REVIEW (3) even when envelope had extra prose/fields!
                exit_code = compute_exit_code(res.status, SectionStatus.PASS, parsed.status)
                self.assertEqual(exit_code, ExitCode.FAIL)
                # Report MUST NOT leak the matched sensitive string!
                public_json = json.dumps(res.to_public_dict(), ensure_ascii=False)
                self.assertNotIn(forbidden, public_json)
                self.assertNotIn("DEMO_ONLY_NOT_A_CREDENTIAL", public_json)

    def test_v2_03_06_ip_prefix_and_normal_line_numbers_do_not_false_positive(self):
        # Source has IP 10.88.0.12 and short integer request_id 42.
        raw_src = '{"req":42,"ip":"10.88.0.12","status":504,"event":"TimeoutError","line":42}\n'
        src = Source(
            source_id=1,
            origin=SourceOrigin.PASTE,
            declared_kind=InputKind.REQUEST_JSONL,
            label="app",
            raw_text=raw_src,
            raw_bytes=raw_src.encode("utf-8"),
            line_count=1,
        )
        # Clean candidate keeps line=42 (diagnostic) and mentions unrelated 10.88.0.123 (longer IP).
        clean_cand = (
            '{"format":"traceveil-share-v1","version":1,"profile":"request","question":"Check?","synthetic_demo":true}\n'
            '{"source":1,"record":1,"kind":"request_app","fields":{"request":"REQ_01","event":"TimeoutError","line":42,"ip":"10.88.0.123"}}\n'
        ).encode("utf-8")
        parsed_clean = parse_external_candidate(clean_cand, expected_positions=((1, 1),))
        res_clean = verify_privacy_residuals((src,), parsed_clean)
        self.assertEqual(res_clean.status, SectionStatus.PASS)
        self.assertEqual(res_clean.residual_hits, 0)

        # Now leak the exact IP 10.88.0.12 -> MUST fail.
        leaked_ip = clean_cand.replace(b"10.88.0.123", b"10.88.0.12")
        res_ip = verify_privacy_residuals((src,), parse_external_candidate(leaked_ip, expected_positions=((1, 1),)))
        self.assertEqual(res_ip.status, SectionStatus.FAIL)

        # Now leak short numeric request_id 42 back into the structured "request" field -> MUST fail.
        leaked_short = clean_cand.replace(b'"REQ_01"', b'"42"')
        res_short = verify_privacy_residuals((src,), parse_external_candidate(leaked_short, expected_positions=((1, 1),)))
        self.assertEqual(res_short.status, SectionStatus.FAIL)

    def test_v2_03_06_manual_annotation_residual_and_no_evidence_cannot_pass(self):
        raw_src = "custom business code SYNTH_PROJECT_CODENAME_X status=504\n"
        src = Source(
            source_id=1,
            origin=SourceOrigin.PASTE,
            declared_kind=InputKind.TERMINAL_TEXT,
            label="term",
            raw_text=raw_src,
            raw_bytes=raw_src.encode("utf-8"),
            line_count=1,
        )
        start = raw_src.index("SYNTH_PROJECT_CODENAME_X")
        manual = ManualAnnotation(
            location=Location(
                source=1,
                record=1,
                line=1,
                span=TextSpan(start=start, end=start + len("SYNTH_PROJECT_CODENAME_X")),
            ),
            action=PolicyAction.REMOVE,
            category=FindingCategory.UNCOVERED_TEXT,
        )
        leaked_cand = (
            '{"format":"traceveil-share-v1","version":1,"profile":"terminal","question":"","synthetic_demo":true}\n'
            '{"source":1,"record":1,"kind":"terminal_line","fields":{"status":504,"text":"SYNTH_PROJECT_CODENAME_X"}}\n'
        ).encode("utf-8")
        res = verify_privacy_residuals(
            (src,),
            parse_external_candidate(leaked_cand, expected_positions=((1, 1),)),
            manual_annotations=(manual,),
        )
        self.assertEqual(res.status, SectionStatus.FAIL)
        self.assertNotIn("SYNTH_PROJECT_CODENAME_X", json.dumps(res.to_public_dict()))

        # Empty source / no evidence cannot pass.
        empty_res = verify_privacy_residuals((), parse_external_candidate(FROZEN_JSONL.read_bytes()))
        self.assertEqual(empty_res.status, SectionStatus.REVIEW)
        self.assertIn("insufficient_privacy_evidence", empty_res.section.reason_codes)


if __name__ == "__main__":
    unittest.main()
