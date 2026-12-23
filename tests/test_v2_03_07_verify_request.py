"""Tests for V2-03-07: independent cross-file request correlation verifier."""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import unittest

from traceveil.v2.candidate_parser import parse_external_candidate
from traceveil.v2.case504_query import (
    build_comparison_candidates,
    load_case504,
    query_504_matches,
)
from traceveil.v2.contracts import (
    SHARE_FORMAT,
    EnvelopeFormat,
    InputKind,
    RecordKind,
    SectionStatus,
    ShareHeader,
    ShareRecord,
    serialize_candidate,
)
from traceveil.v2.ingest import file_input, paste_input, read_sources
from traceveil.v2.project import project_sources
from traceveil.v2.verify_request import verify_request_correlation

PROJECT = Path(__file__).resolve().parents[1]
CASE504 = PROJECT / "src/traceveil/v2/data/case504"


def _encode_request_candidate(
    gateway_rows: list[dict],
    app_rows: list[dict],
    *,
    envelope: EnvelopeFormat = EnvelopeFormat.JSONL,
) -> bytes:
    records: list[ShareRecord] = []
    for idx, row in enumerate(gateway_rows, 1):
        fields = {}
        if "request_id" in row and row["request_id"] not in ("", None):
            fields["request"] = row["request_id"]
        if "status" in row:
            fields["status"] = row["status"]
        records.append(
            ShareRecord(source=1, record=idx, kind=RecordKind.REQUEST_GATEWAY, fields=fields)
        )
    for idx, row in enumerate(app_rows, 1):
        fields = {}
        if "req" in row and row["req"] not in ("", None):
            fields["request"] = row["req"]
        if "event" in row:
            fields["event"] = row["event"]
        if "line" in row:
            fields["line"] = row["line"]
        records.append(
            ShareRecord(source=2, record=idx, kind=RecordKind.REQUEST_APP, fields=fields)
        )
    header = ShareHeader(
        format=SHARE_FORMAT,
        version=1,
        profile="request",
        question="504 root cause?",
    )
    return serialize_candidate(header, tuple(records), envelope_format=envelope).payload_bytes


class V20307VerifyRequestTests(unittest.TestCase):
    def _case504_sources(self, *, noid: bool = False):
        suffix = "_noid" if noid else ""
        return read_sources(
            [
                file_input(CASE504 / f"gateway{suffix}.jsonl", declared_kind=InputKind.REQUEST_JSONL),
                file_input(CASE504 / f"app{suffix}.jsonl", declared_kind=InputKind.REQUEST_JSONL),
            ]
        )

    def test_v2_03_07_parameterized_four_case504_candidates_against_independent_oracle(self):
        gateway, app = load_case504(noid=False)
        truth = json.loads((CASE504 / "ground_truth.json").read_text(encoding="utf-8"))
        expected_truth = Counter(tuple(item) for item in truth["expected_answers"])
        # Independent ground-truth oracle from V2-01-04 (never using verify_request_correlation as oracle).
        self.assertEqual(query_504_matches(gateway, app), expected_truth)

        sources = self._case504_sources(noid=False)
        candidates = build_comparison_candidates(gateway, app)
        expected_outcomes = {
            "consistent_alias": (SectionStatus.PASS, 0),
            "uniform_mask": (SectionStatus.FAIL, 1),
            "per_file_alias": (SectionStatus.FAIL, 1),
            "swapped_app_alias": (SectionStatus.FAIL, 1),
        }

        for mode, (expected_status, expected_code) in expected_outcomes.items():
            cand_gw, cand_app = candidates[mode]
            oracle_matches = query_504_matches(cand_gw, cand_app)
            if mode == "consistent_alias":
                self.assertEqual(oracle_matches, expected_truth)
            else:
                self.assertNotEqual(oracle_matches, expected_truth)

            for envelope in (EnvelopeFormat.JSONL, EnvelopeFormat.MARKDOWN):
                with self.subTest(mode=mode, envelope=str(envelope)):
                    raw_bytes = _encode_request_candidate(cand_gw, cand_app, envelope=envelope)
                    parsed = parse_external_candidate(
                        raw_bytes,
                        expected_positions={(1, 1), (1, 2), (2, 1), (2, 2)},
                    )
                    res = verify_request_correlation(sources, parsed)
                    self.assertEqual(res.status, expected_status)
                    self.assertEqual(res.exit_code, expected_code)
                    self.assertEqual(res.applicable_queries, 1)

    def test_v2_03_07_line_42_to_88_and_aligned_emptied_query_fail_while_noid_and_dropped_review(self):
        gateway, app = load_case504(noid=False)
        sources = self._case504_sources(noid=False)
        cand_gw, cand_app = build_comparison_candidates(gateway, app)["consistent_alias"]

        # 1. Mutate line 42 -> 88 while keeping consistent aliases -> FAIL (1).
        mutated_app = [dict(cand_app[0], line=88), dict(cand_app[1])]
        parsed_line_mut = parse_external_candidate(
            _encode_request_candidate(cand_gw, mutated_app),
            expected_positions={(1, 1), (1, 2), (2, 1), (2, 2)},
        )
        res_line = verify_request_correlation(sources, parsed_line_mut)
        self.assertEqual(res_line.status, SectionStatus.FAIL)
        self.assertEqual(res_line.exit_code, 1)
        self.assertIn("diagnostic_field_mismatch", res_line.section.reason_codes)

        # 2. Source has answer and all 4 records are aligned, but candidate wipes output request IDs -> FAIL (1).
        emptied_app = [{"event": r["event"], "line": r["line"]} for r in cand_app]
        parsed_emptied = parse_external_candidate(
            _encode_request_candidate(cand_gw, emptied_app),
            expected_positions={(1, 1), (1, 2), (2, 1), (2, 2)},
        )
        res_empty = verify_request_correlation(sources, parsed_emptied)
        self.assertEqual(res_empty.status, SectionStatus.FAIL)
        self.assertEqual(res_empty.exit_code, 1)
        self.assertIn("query_504_emptied", res_empty.section.reason_codes)

        # 3. Dropped A1 (unaligned, no mutation on remaining records) -> REVIEW (3).
        dropped_a1_bytes = serialize_candidate(
            ShareHeader(format=SHARE_FORMAT, version=1, profile="request", question=""),
            (
                ShareRecord(source=1, record=1, kind=RecordKind.REQUEST_GATEWAY, fields={"request": "X", "status": 504}),
                ShareRecord(source=1, record=2, kind=RecordKind.REQUEST_GATEWAY, fields={"request": "Y", "status": 200}),
                ShareRecord(source=2, record=2, kind=RecordKind.REQUEST_APP, fields={"request": "Y", "event": "RetryOK", "line": 88}),
            ),
            envelope_format=EnvelopeFormat.JSONL,
        ).payload_bytes
        parsed_dropped = parse_external_candidate(
            dropped_a1_bytes,
            expected_positions={(1, 1), (1, 2), (2, 1), (2, 2)},
        )
        res_dropped = verify_request_correlation(sources, parsed_dropped)
        self.assertEqual(res_dropped.status, SectionStatus.REVIEW)
        self.assertEqual(res_dropped.exit_code, 3)

        # 4. No optional "id" field (gateway_noid + app_noid) still passes via positional alignment -> PASS (0).
        noid_sources = self._case504_sources(noid=True)
        noid_gw, noid_app = load_case504(noid=True)
        noid_cand_gw, noid_cand_app = build_comparison_candidates(noid_gw, noid_app)["consistent_alias"]
        parsed_noid = parse_external_candidate(
            _encode_request_candidate(noid_cand_gw, noid_cand_app),
            expected_positions={(1, 1), (1, 2), (2, 1), (2, 2)},
        )
        res_noid = verify_request_correlation(noid_sources, parsed_noid)
        self.assertEqual(res_noid.status, SectionStatus.PASS)
        self.assertEqual(res_noid.exit_code, 0)

        # 5. All-empty request IDs in original source -> original query has no valid results -> REVIEW (3).
        empty_id_sources = read_sources(
            [
                paste_input('{"request_id":"","status":504}\n{"request_id":"","status":200}\n', declared_kind=InputKind.REQUEST_JSONL),
                paste_input('{"req":"","event":"TimeoutError","line":42}\n{"req":"","event":"RetryOK","line":88}\n', declared_kind=InputKind.REQUEST_JSONL),
            ]
        )
        parsed_empty_ids = parse_external_candidate(
            _encode_request_candidate(
                [{"status": 504}, {"status": 200}],
                [{"event": "TimeoutError", "line": 42}, {"event": "RetryOK", "line": 88}],
            ),
            expected_positions={(1, 1), (1, 2), (2, 1), (2, 2)},
        )
        res_empty_ids = verify_request_correlation(empty_id_sources, parsed_empty_ids)
        self.assertEqual(res_empty_ids.status, SectionStatus.REVIEW)
        self.assertEqual(res_empty_ids.exit_code, 3)
        self.assertIn("no_valid_original_query_results", res_empty_ids.section.reason_codes)

        # 6. Strict type separation: int 17 vs str "17" merged to same alias -> FAIL (1).
        typed_sources = read_sources(
            [
                paste_input('{"request_id":17,"status":504}\n{"request_id":"17","status":200}\n', declared_kind=InputKind.REQUEST_JSONL),
                paste_input('{"req":17,"event":"TimeoutError","line":42}\n{"req":"17","event":"RetryOK","line":88}\n', declared_kind=InputKind.REQUEST_JSONL),
            ]
        )
        parsed_typed_merge = parse_external_candidate(
            _encode_request_candidate(
                [{"request_id": "X", "status": 504}, {"request_id": "X", "status": 200}],
                [{"req": "X", "event": "TimeoutError", "line": 42}, {"req": "X", "event": "RetryOK", "line": 88}],
            ),
            expected_positions={(1, 1), (1, 2), (2, 1), (2, 2)},
        )
        res_typed = verify_request_correlation(typed_sources, parsed_typed_merge)
        self.assertEqual(res_typed.status, SectionStatus.FAIL)
        self.assertIn("alias_merge", res_typed.section.reason_codes)

    def test_v2_03_07_equal_count_different_source_position_and_duplicate_results(self):
        # Two app rows BOTH have ("TimeoutError", 42), one for r-17 at (2,1) and one for r-28 at (2,2).
        # Swapping aliases yields EXACTLY 1 match with identical ("TimeoutError", 42), but at (2,2) instead of (2,1)!
        gw_raw = (
            '{"request_id":"r-17","status":504}\n'
            '{"request_id":"r-28","status":200}\n'
        )
        app_raw = (
            '{"req":"r-17","event":"TimeoutError","line":42}\n'
            '{"req":"r-28","event":"TimeoutError","line":42}\n'
        )
        sources = read_sources(
            [
                paste_input(gw_raw, declared_kind=InputKind.REQUEST_JSONL),
                paste_input(app_raw, declared_kind=InputKind.REQUEST_JSONL),
            ]
        )
        swapped_bytes = _encode_request_candidate(
            [{"request_id": "A", "status": 504}, {"request_id": "B", "status": 200}],
            [
                {"req": "B", "event": "TimeoutError", "line": 42},
                {"req": "A", "event": "TimeoutError", "line": 42},
            ],
        )
        parsed_swapped = parse_external_candidate(
            swapped_bytes, expected_positions={(1, 1), (1, 2), (2, 1), (2, 2)}
        )
        res_pos = verify_request_correlation(sources, parsed_swapped)
        self.assertEqual(res_pos.status, SectionStatus.FAIL)
        self.assertEqual(res_pos.original_match_count, 1)
        self.assertEqual(res_pos.candidate_match_count, 1)
        self.assertIn("query_504_mismatch", res_pos.section.reason_codes)

        # Duplicate results: 2 gateway 504 rows x 2 app rows for r-17 -> multiset count = 4!
        dup_gw = '{"request_id":"r-17","status":504}\n{"request_id":"r-17","status":504}\n'
        dup_app = '{"req":"r-17","event":"TimeoutError","line":42}\n{"req":"r-17","event":"TimeoutError","line":42}\n'
        dup_sources = read_sources(
            [
                paste_input(dup_gw, declared_kind=InputKind.REQUEST_JSONL),
                paste_input(dup_app, declared_kind=InputKind.REQUEST_JSONL),
            ]
        )
        dup_ok = parse_external_candidate(
            _encode_request_candidate(
                [{"request_id": "Z", "status": 504}, {"request_id": "Z", "status": 504}],
                [{"req": "Z", "event": "TimeoutError", "line": 42}, {"req": "Z", "event": "TimeoutError", "line": 42}],
            ),
            expected_positions={(1, 1), (1, 2), (2, 1), (2, 2)},
        )
        res_dup_ok = verify_request_correlation(dup_sources, dup_ok)
        self.assertEqual(res_dup_ok.status, SectionStatus.PASS)
        self.assertEqual(res_dup_ok.original_match_count, 4)
        self.assertEqual(res_dup_ok.candidate_match_count, 4)

        # Splitting one duplicate row breaks multiset multiplicity (4 -> 2) -> FAIL!
        dup_bad = parse_external_candidate(
            _encode_request_candidate(
                [{"request_id": "Z1", "status": 504}, {"request_id": "Z2", "status": 504}],
                [{"req": "Z1", "event": "TimeoutError", "line": 42}, {"req": "Z1", "event": "TimeoutError", "line": 42}],
            ),
            expected_positions={(1, 1), (1, 2), (2, 1), (2, 2)},
        )
        res_dup_bad = verify_request_correlation(dup_sources, dup_bad)
        self.assertEqual(res_dup_bad.status, SectionStatus.FAIL)
        self.assertIn("alias_split", res_dup_bad.section.reason_codes)

    def test_pair_limit_excludes_all_self_joins_at_duplicate_positions(self):
        sources = read_sources([paste_input(
            '{"request_id":"r","status":504,"event":"first","line":1}\n'
            '{"request_id":"r","event":"second","line":2}\n',
            declared_kind=InputKind.REQUEST_JSONL,
        )])
        first = {
            "source": 1, "record": 1, "kind": "request_record",
            "fields": {"request": "alias", "status": 504, "event": "first", "line": 1},
        }
        second = {
            "source": 1, "record": 2, "kind": "request_record",
            "fields": {"request": "alias", "event": "second", "line": 2},
        }
        header = {"format": SHARE_FORMAT, "version": 1, "profile": "request", "question": ""}
        payload = "".join(json.dumps(row) + "\n" for row in (header, first, first, second))
        parsed = parse_external_candidate(payload.encode())

        # One original answer and two candidate copies fit the limit exactly.
        result = verify_request_correlation(sources, parsed, max_correlation_pairs=3)
        self.assertEqual(result.status, SectionStatus.REVIEW)
        self.assertEqual(result.section.reason_codes, ("record_alignment_incomplete",))
        self.assertEqual(result.original_match_count, 1)
        self.assertEqual(result.candidate_match_count, 2)
        self.assertEqual(result.missing_match_count, 0)
        self.assertEqual(result.extra_match_count, 1)
        limited = verify_request_correlation(sources, parsed, max_correlation_pairs=2)
        self.assertEqual(limited.section.reason_codes, ("correlation_pair_limit_exceeded",))

    def test_v2_03_07_same_name_different_scopes_and_projection_with_random_aliases(self):
        # Source 1 (tenant_a gateway) + Source 2 (tenant_a app) + Source 3 (tenant_b app) all use "r-17"!
        sources = read_sources(
            [
                paste_input('{"request_id":"r-17","status":504}\n', declared_kind=InputKind.REQUEST_JSONL),
                paste_input('{"req":"r-17","event":"TimeoutError","line":42}\n', declared_kind=InputKind.REQUEST_JSONL),
                paste_input('{"req":"r-17","event":"OtherErr","line":99}\n', declared_kind=InputKind.REQUEST_JSONL),
            ]
        )
        scopes = {1: "tenant_a", 2: "tenant_a", 3: "tenant_b"}

        # End-to-end projection with random ephemeral aliases (never asserting alias literal spelling!).
        proj = project_sources(sources, source_scopes=scopes)
        self.assertEqual(proj.status, SectionStatus.PASS)
        assert proj.header is not None
        cand_bytes = serialize_candidate(
            proj.header, proj.records, envelope_format=EnvelopeFormat.JSONL
        ).payload_bytes
        parsed_ok = parse_external_candidate(cand_bytes, expected_positions={(1, 1), (2, 1), (3, 1)})
        res_ok = verify_request_correlation(sources, parsed_ok, source_scopes=scopes)
        self.assertEqual(res_ok.status, SectionStatus.PASS)
        self.assertEqual(res_ok.original_match_count, 1)
        self.assertEqual(res_ok.candidate_match_count, 1)

        # Collapsing tenant_a and tenant_b "r-17" onto the same alias -> FAIL (alias_merge + spurious join)!
        collapsed = serialize_candidate(
            ShareHeader(format=SHARE_FORMAT, version=1, profile="request", question=""),
            (
                ShareRecord(source=1, record=1, kind=RecordKind.REQUEST_GATEWAY, fields={"request": "SAME", "status": 504}),
                ShareRecord(source=2, record=1, kind=RecordKind.REQUEST_APP, fields={"request": "SAME", "event": "TimeoutError", "line": 42}),
                ShareRecord(source=3, record=1, kind=RecordKind.REQUEST_APP, fields={"request": "SAME", "event": "OtherErr", "line": 99}),
            ),
            envelope_format=EnvelopeFormat.JSONL,
        ).payload_bytes
        parsed_bad = parse_external_candidate(collapsed, expected_positions={(1, 1), (2, 1), (3, 1)})
        res_bad = verify_request_correlation(sources, parsed_bad, source_scopes=scopes)
        self.assertEqual(res_bad.status, SectionStatus.FAIL)
        self.assertIn("alias_merge", res_bad.section.reason_codes)
        self.assertIn("query_504_mismatch", res_bad.section.reason_codes)

        # Non-request input -> NA!
        tb_src = read_sources(
            [paste_input('Traceback (most recent call last):\n  File "a.py", line 1, in f\nValueError\n', declared_kind=InputKind.PYTHON_TRACEBACK)]
        )
        res_na = verify_request_correlation(tb_src, parsed_ok)
        self.assertEqual(res_na.status, SectionStatus.NA)
        self.assertEqual(res_na.applicable_queries, 0)


if __name__ == "__main__":
    unittest.main()
