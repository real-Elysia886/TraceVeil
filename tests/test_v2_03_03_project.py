"""Tests for V2-03-03: policy-driven finite field projection engine."""

from __future__ import annotations

import json
from pathlib import Path
import unittest

from traceveil.v2.contracts import InputKind, RecordKind, SectionStatus
from traceveil.v2.ingest import file_input, paste_input, read_sources
from traceveil.v2.project import project_sources

PROJECT = Path(__file__).resolve().parents[1]
CASE504 = PROJECT / "src/traceveil/v2/data/case504"


class V20303ProjectTests(unittest.TestCase):
    def test_v2_03_03_case504_preserves_504_42_and_request_equality_while_removing_secrets_and_mutating_nothing(self):
        sources = read_sources(
            [
                file_input(CASE504 / "gateway.jsonl", declared_kind=InputKind.REQUEST_JSONL),
                file_input(CASE504 / "app.jsonl", declared_kind=InputKind.REQUEST_JSONL),
            ]
        )
        before_bytes = [s.raw_bytes for s in sources]
        question = "Why did r-17 fail for demo_user with authorization=DEMO_ONLY_NOT_A_CREDENTIAL?"

        first = project_sources(
            sources,
            question=question,
            allowed_basenames={"client.py"},
        )
        second = project_sources(
            sources,
            question=question,
            allowed_basenames={"client.py"},
        )

        # Sources remain strictly unmodified.
        self.assertEqual([s.raw_bytes for s in sources], before_bytes)
        self.assertEqual(first.status, SectionStatus.PASS)
        self.assertEqual(second.status, SectionStatus.PASS)
        self.assertEqual(len(first.records), 4)
        self.assertEqual(len(second.records), 4)
        assert first.header is not None and second.header is not None

        # Preserves 504, 200, TimeoutError, 42, RetryOK, 88 and exact request equality (G1==A1, G2==A2, G1!=G2).
        for run in (first, second):
            g1, g2, a1, a2 = run.records
            self.assertEqual(g1.fields["status"], 504)
            self.assertEqual(g1.fields["authorization"], "[REMOVED]")
            self.assertEqual(g2.fields["status"], 200)
            self.assertEqual(a1.fields["event"], "TimeoutError")
            self.assertEqual(a1.fields["line"], 42)
            self.assertEqual(a1.fields["file"], "client.py")
            self.assertEqual(a2.fields["event"], "RetryOK")
            self.assertEqual(a2.fields["line"], 88)
            self.assertEqual(g1.fields["request"], a1.fields["request"])
            self.assertEqual(g2.fields["request"], a2.fields["request"])
            self.assertNotEqual(g1.fields["request"], g2.fields["request"])
            # Title/question shares the EXACT SAME alias for r-17 and removes demo_user & secret!
            assert run.header is not None
            self.assertIn(g1.fields["request"], run.header.question)
            self.assertIn("[REMOVED]", run.header.question)

            blob = json.dumps(
                {
                    "header": run.header.to_dict(),
                    "records": [r.to_dict() for r in run.records],
                    "public": run.to_public_dict(),
                },
                ensure_ascii=False,
            )
            for forbidden in ("DEMO_ONLY_NOT_A_CREDENTIAL", "demo_user", "/home/", "r-17", "r-28"):
                self.assertNotIn(forbidden, blob)

        # Two independent runs allocate distinct ephemeral aliases while keeping identical relations!
        self.assertNotEqual(first.records[0].fields["request"], second.records[0].fields["request"])
        self.assertEqual([d.disposition for d in first.dispositions], ["projected", "projected"])

    def test_v2_03_03_json_escapes_multibyte_prefixes_and_same_basename_paths_disambiguated(self):
        # Escaped Chinese request ID + multibyte Chinese prefix + two same-named client.py in distinct dirs!
        gw_text = '{"request_id":"\\u5408\\u6210-17","status":504,"host":"api.shop.internal"}\n'
        app_text = (
            '{"req":"合成-17","event":"TimeoutError","line":42,"file":"/home/张伟/svc_a/client.py"}\n'
            '{"req":"合成-17","event":"TimeoutError","line":43,"file":"/home/张伟/svc_b/client.py"}\n'
        )
        sources = read_sources(
            [
                paste_input(gw_text, declared_kind=InputKind.REQUEST_JSONL),
                paste_input(app_text, declared_kind=InputKind.REQUEST_JSONL),
            ]
        )
        question = "请问主机 api.shop.internal 上请求 合成-17 为何超时？"
        res = project_sources(sources, question=question, allowed_basenames={"client.py"})
        self.assertEqual(res.status, SectionStatus.PASS)
        g1, a1, a2 = res.records

        # JSON-escaped \u5408\u6210-17 and raw UTF-8 合成-17 resolve to the EXACT SAME alias!
        self.assertEqual(g1.fields["request"], a1.fields["request"])
        self.assertEqual(g1.fields["request"], a2.fields["request"])
        assert res.header is not None
        self.assertIn(g1.fields["request"], res.header.question)
        self.assertIn(g1.fields["host"], res.header.question)

        # Same basename client.py in svc_a vs svc_b get DISTINCT file_ids!
        self.assertEqual(a1.fields["file"], "client.py")
        self.assertEqual(a2.fields["file"], "client.py")
        self.assertNotEqual(a1.fields["file_id"], a2.fields["file_id"])

        blob = json.dumps(
            {"q": res.header.question, "recs": [r.to_dict() for r in res.records]},
            ensure_ascii=False,
        )
        for forbidden in ("张伟", "svc_a", "svc_b", "合成-17", "api.shop.internal"):
            self.assertNotIn(forbidden, blob)

    def test_v2_03_03_unknown_free_text_forces_review_and_is_not_copied(self):
        raw = '{"request_id":"r-17","status":504,"message":"SYNTH_UNKNOWN_BUSINESS_PROSE"}\n'
        sources = read_sources([paste_input(raw, declared_kind=InputKind.REQUEST_JSONL)])
        res = project_sources(sources)
        self.assertEqual(res.status, SectionStatus.REVIEW)
        self.assertIn("uncovered_free_text", res.reason_codes)
        self.assertEqual(res.uncovered_segments, 1)
        self.assertNotIn("SYNTH_UNKNOWN_BUSINESS_PROSE", json.dumps([r.to_dict() for r in res.records]))
        self.assertEqual(res.dispositions[0].disposition, "review")

    def test_repeated_question_values_keep_scopes_and_credential_removal_priority(self):
        row = json.dumps({
            "request_id": "合成-r17",
            "status": 504,
            "user": "SYNTH_VAR",
            "authorization": "Bearer SYNTH_VAR",
        })
        sources = read_sources([
            paste_input(row + "\n", declared_kind=InputKind.REQUEST_JSONL) for _ in range(3)
        ])
        question = "合成-r17 合成-r17 SYNTH_VAR extra"
        result = project_sources(
            sources,
            question=question,
            question_removals=[(question.index("extra"), len(question))],
            source_scopes={1: "team-a", 2: "team-b", 3: "team-a"},
        )
        self.assertEqual(result.status, SectionStatus.PASS)
        first, second, last = (record.fields["request"] for record in result.records)
        self.assertEqual(first, last)
        self.assertNotEqual(first, second)
        self.assertEqual(result.effective_entities, 3)
        self.assertIsNotNone(result.header)
        self.assertEqual(result.header.question, f"{last} {last} [REMOVED] [REMOVED]")

    def test_mixed_source_counts_survive_a_later_parse_error(self):
        sources = read_sources([
            paste_input('{"request_id":"r-17","status":504,"unknown":7}\n', declared_kind=InputKind.REQUEST_JSONL),
            paste_input("orphan\n", declared_kind=InputKind.PYTHON_TRACEBACK),
            paste_input("status=504 extra\n", declared_kind=InputKind.TERMINAL_TEXT),
            paste_input("{}X\n", declared_kind=InputKind.REQUEST_JSONL),
        ])
        result = project_sources(sources)
        self.assertEqual(result.status, SectionStatus.ERROR)
        self.assertIsNone(result.header)
        self.assertEqual([record.position_key for record in result.records], [(1, 1), (3, 1)])
        self.assertEqual(result.uncovered_segments, 2)
        self.assertEqual(
            [(d.disposition, d.projected_records, d.removed_fields, d.uncovered_count) for d in result.dispositions],
            [("review", 1, 1, 1), ("review", 0, 1, 1), ("review", 1, 0, 1), ("error", 0, 0, 0)],
        )

    def test_unclosed_block_in_an_otherwise_structured_secret_requires_review(self):
        marker = "-----BEGIN RSA PRIVATE KEY-----SYNTHETIC"
        row = json.dumps({"request_id": "r-17", "status": 504, "authorization": marker})
        sources = read_sources([paste_input(row + "\n", declared_kind=InputKind.REQUEST_JSONL)])
        result = project_sources(sources)
        self.assertEqual(result.status, SectionStatus.REVIEW)
        self.assertIn("unclosed_high_risk_block", result.reason_codes)
        self.assertEqual(result.records[0].fields["authorization"], "[REMOVED]")
        self.assertNotIn(marker, repr(result))

    def test_v2_03_03_clean_python_traceback_projects_and_passes(self):
        tb = (
            "Traceback (most recent call last):\n"
            '  File "/home/demo_user/billing/client.py", line 42, in charge\n'
            "    call_api()\n"
            '  File "/home/demo_user/shipping/client.py", line 88, in send\n'
            "    raise TimeoutError('SYNTH_ERR_DETAIL')\n"
            "TimeoutError: SYNTH_ERR_DETAIL\n"
        )
        sources = read_sources([paste_input(tb, declared_kind=InputKind.PYTHON_TRACEBACK)])
        res = project_sources(sources, allowed_basenames={"client.py"})
        self.assertEqual(res.status, SectionStatus.PASS)
        self.assertEqual(res.profile, "traceback")
        self.assertEqual(len(res.records), 3)
        self.assertEqual(res.records[0].kind, RecordKind.TRACEBACK_FRAME)
        self.assertEqual(res.records[2].kind, RecordKind.TRACEBACK_EXCEPTION)
        self.assertNotEqual(res.records[0].fields["file_id"], res.records[1].fields["file_id"])
        blob = json.dumps([r.to_dict() for r in res.records], ensure_ascii=False)
        for forbidden in ("demo_user", "billing", "shipping", "SYNTH_ERR_DETAIL"):
            self.assertNotIn(forbidden, blob)


if __name__ == "__main__":
    unittest.main()
