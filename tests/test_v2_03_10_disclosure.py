from __future__ import annotations

import json
import unittest

from traceveil.v2.adapter_jsonl import DEFAULT_REQUEST_CONFIG, RequestJSONLConfig
from traceveil.v2.contracts import ContractError, InputKind, SectionStatus
from traceveil.v2.disclosure import (
    audit_request_disclosure,
    plan_request_disclosure,
    render_request_disclosure,
)
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.project import project_sources


def make_sources(gateway: list[dict], app: list[dict]):
    def encode(rows: list[dict]) -> str:
        return "".join(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n" for row in rows)

    return read_sources(
        [
            paste_input(encode(gateway), declared_kind=InputKind.REQUEST_JSONL),
            paste_input(encode(app), declared_kind=InputKind.REQUEST_JSONL),
        ]
    )


def minimal_candidate(sources, *, target_status=504, config=DEFAULT_REQUEST_CONFIG, scopes=None):
    plan = plan_request_disclosure(sources, target_status=target_status, config=config, source_scopes=scopes)
    projection = project_sources(sources, profile="request", config=config, source_scopes=scopes)
    rendered = render_request_disclosure(projection, plan)
    return plan, rendered.payload_bytes


def replace_all_aliases(candidate, value):
    rows = [json.loads(line) for line in candidate.splitlines()]
    for record in rows[1:]:
        record["fields"]["request"] = value
    return "".join(json.dumps(row) + "\n" for row in rows).encode()


class MinimumDisclosureTests(unittest.TestCase):
    def test_selected_status_controls_both_original_and_candidate_answers(self):
        sources = make_sources(
            [{"request_id": "req-a", "status": 504}, {"request_id": "req-b", "status": 502}],
            [{"req": "req-a", "event": "Timeout", "line": 8}, {"req": "req-b", "event": "Reset", "line": 9}],
        )
        plan, candidate = minimal_candidate(sources, target_status=502)
        self.assertEqual(plan.positions, ((1, 2), (2, 2)))
        self.assertEqual(plan.answers, (((1, 2), (2, 2), "Reset", 9),))
        checked = audit_request_disclosure(sources, candidate, target_status=502, max_correlation_pairs=1)
        self.assertIs(checked.status, SectionStatus.PASS)
        changed = candidate.replace(b'"status":502', b'"status":504')
        failed = audit_request_disclosure(sources, changed, target_status=502)
        self.assertIs(failed.status, SectionStatus.FAIL)
        self.assertIn("witness_answer_mismatch", failed.reason_codes)

    def test_nested_request_binding_is_a_privacy_target_even_when_pairing_is_correct(self):
        raw = "PRIVATE_DISCLOSURE_ID_4242"
        sources = make_sources(
            [{"metadata": {"id": raw}, "status": 504}],
            [{"metadata": {"id": raw}, "event": "Timeout", "line": 5}],
        )
        config = RequestJSONLConfig(request_fields=("metadata.id",))
        _, candidate = minimal_candidate(sources, config=config)
        self.assertEqual(audit_request_disclosure(sources, candidate, config=config).exit_code, 0)
        exposed = replace_all_aliases(candidate, raw)
        checked = audit_request_disclosure(sources, exposed, config=config)
        self.assertIs(checked.status, SectionStatus.FAIL)
        self.assertIs(checked.privacy.status, SectionStatus.FAIL)
        self.assertEqual(checked.expected_answer_count, checked.candidate_answer_count)
        self.assertNotIn(raw, repr(checked.to_public_dict()))

    def test_scopes_and_types_partition_originals_but_aliases_must_stand_alone(self):
        gateway = '{"request_id":"repeat-id","status":504}\n'
        app = '{"req":"repeat-id","event":"Retry","line":12}\n'
        sources = read_sources([
            paste_input(line, declared_kind=InputKind.REQUEST_JSONL) for line in (gateway, app, gateway, app)
        ])
        scopes = {1: "team-a", 2: "team-a", 3: "team-b", 4: "team-b"}
        plan, candidate = minimal_candidate(sources, scopes=scopes)
        self.assertEqual(plan.answer_count, 2)
        checked = audit_request_disclosure(sources, candidate, source_scopes=scopes, max_correlation_pairs=2)
        self.assertIs(checked.status, SectionStatus.PASS)
        merged = replace_all_aliases(candidate, "merged-alias")
        failed = audit_request_disclosure(sources, merged, source_scopes=scopes, max_correlation_pairs=2)
        self.assertIs(failed.status, SectionStatus.FAIL)
        self.assertEqual(failed.candidate_answer_count, 4)
        self.assertIn("correlation_pair_limit_exceeded", failed.reason_codes)
        self.assertIn("witness_answer_mismatch", failed.reason_codes)
        self.assertIs(failed.privacy.status, SectionStatus.PASS)

    def test_same_source_matches_are_excluded_even_when_both_endpoints_have_both_roles(self):
        row = {"request_id": "req-a", "status": 504, "event": "Reset", "line": 10}
        sources = make_sources([row, row], [row])
        plan, candidate = minimal_candidate(sources)
        self.assertEqual(plan.answer_count, 4)
        self.assertTrue(all(gateway[0] != app[0] for gateway, app, _, _ in plan.answers))
        self.assertEqual(plan.field_map[1, 1], {"request", "status", "event", "line"})
        self.assertIs(audit_request_disclosure(sources, candidate).status, SectionStatus.PASS)
        blocked = plan_request_disclosure(sources, max_correlation_pairs=3)
        self.assertIs(blocked.status, SectionStatus.REVIEW)
        self.assertEqual(blocked.reason_codes, ("correlation_pair_limit_exceeded",))
        self.assertEqual((blocked.positions, blocked.answers), ((), ()))
        with self.assertRaises(ContractError):
            render_request_disclosure(project_sources(sources), blocked)

    def test_duplicate_join_answers_and_endpoint_union(self):
        sources = make_sources(
            [
                {"request_id": "a", "status": 504},
                {"request_id": "a", "status": 504},
                {"request_id": "b", "status": 504},
            ],
            [
                {"req": "a", "event": "TimeoutError", "line": 42},
                {"req": "b", "event": "OtherError", "line": 50},
                {"req": "a", "event": "RetryError", "line": 43},
            ],
        )
        plan = plan_request_disclosure(sources)
        self.assertIs(plan.status, SectionStatus.PASS)
        self.assertEqual(plan.answer_count, 5)
        self.assertEqual(plan.positions, ((1, 1), (1, 2), (1, 3), (2, 1), (2, 2), (2, 3)))

    def test_generated_witness_is_independently_verified(self):
        sources = make_sources(
            [{"request_id": "a", "status": 504}],
            [{"req": "a", "event": "超时", "line": 42}],
        )
        plan, candidate = minimal_candidate(sources)
        result = audit_request_disclosure(sources, candidate)
        self.assertEqual(plan.answer_count, 1)
        self.assertIs(result.status, SectionStatus.PASS)
        self.assertEqual(result.expected_position_count, 2)
        self.assertEqual(result.candidate_answer_count, 1)
        self.assertEqual(result.privacy.status, SectionStatus.PASS)

    def test_omitted_endpoint_is_a_failure(self):
        sources = make_sources(
            [{"request_id": "a", "status": 504}],
            [{"req": "a", "event": "TimeoutError", "line": 42}],
        )
        _plan, candidate = minimal_candidate(sources)
        lines = candidate.splitlines(keepends=True)
        shortened = b"".join(lines[:2])
        result = audit_request_disclosure(sources, shortened)
        self.assertIs(result.status, SectionStatus.FAIL)
        self.assertIn("witness_position_mismatch", result.reason_codes)

    def test_extra_field_is_rejected_even_when_answers_still_match(self):
        sources = make_sources(
            [{"request_id": "a", "status": 504}],
            [{"req": "a", "event": "TimeoutError", "line": 42}],
        )
        _plan, candidate = minimal_candidate(sources)
        lines = candidate.decode().splitlines()
        row = json.loads(lines[1])
        row["fields"]["message"] = "unrelated"
        lines[1] = json.dumps(row, ensure_ascii=False, separators=(",", ":"))
        result = audit_request_disclosure(sources, ("\n".join(lines) + "\n").encode())
        self.assertIs(result.status, SectionStatus.FAIL)
        self.assertIn("witness_field_mismatch", result.reason_codes)

    def test_role_kind_must_match_witness_fields(self):
        sources = make_sources(
            [{"request_id": "a", "status": 504}],
            [{"req": "a", "event": "TimeoutError", "line": 42}],
        )
        _plan, candidate = minimal_candidate(sources)
        lines = candidate.decode().splitlines()
        row = json.loads(lines[1])
        row["kind"] = "request_app"
        lines[1] = json.dumps(row, separators=(",", ":"))
        result = audit_request_disclosure(sources, ("\n".join(lines) + "\n").encode())
        self.assertIs(result.status, SectionStatus.FAIL)
        self.assertIn("witness_kind_mismatch", result.reason_codes)

    def test_sensitive_value_reintroduced_into_candidate_fails_privacy(self):
        sources = make_sources(
            [{"request_id": "a", "status": 504, "authorization": "Bearer SECRET_XYZ01234"}],
            [{"req": "a", "event": "TimeoutError", "line": 42}],
        )
        _plan, candidate = minimal_candidate(sources)
        lines = candidate.decode().splitlines()
        row = json.loads(lines[1])
        row["fields"]["authorization"] = "Bearer SECRET_XYZ01234"
        lines[1] = json.dumps(row, separators=(",", ":"))
        result = audit_request_disclosure(sources, ("\n".join(lines) + "\n").encode())
        self.assertIs(result.status, SectionStatus.FAIL)
        self.assertIs(result.privacy.status, SectionStatus.FAIL)
        self.assertIn("witness_field_mismatch", result.reason_codes)

    def test_wrong_pairing_with_same_answer_count_fails(self):
        sources = make_sources(
            [{"request_id": "a", "status": 504}, {"request_id": "b", "status": 504}],
            [{"req": "a", "event": "AError", "line": 1}, {"req": "b", "event": "BError", "line": 2}],
        )
        _plan, candidate = minimal_candidate(sources)
        lines = candidate.decode().splitlines()
        app_one = json.loads(lines[2])
        app_two = json.loads(lines[3])
        app_one["fields"]["request"], app_two["fields"]["request"] = (
            app_two["fields"]["request"],
            app_one["fields"]["request"],
        )
        lines[2] = json.dumps(app_one, separators=(",", ":"))
        lines[3] = json.dumps(app_two, separators=(",", ":"))
        result = audit_request_disclosure(sources, ("\n".join(lines) + "\n").encode())
        self.assertIs(result.status, SectionStatus.FAIL)
        self.assertIn("witness_answer_mismatch", result.reason_codes)

    def test_no_answer_cannot_pass_as_empty_candidate(self):
        sources = make_sources(
            [{"request_id": "a", "status": 200}],
            [{"req": "a", "event": "OK", "line": 1}],
        )
        plan = plan_request_disclosure(sources)
        result = audit_request_disclosure(sources, b"")
        self.assertIs(plan.status, SectionStatus.REVIEW)
        self.assertEqual(plan.answer_count, 0)
        self.assertIs(result.status, SectionStatus.REVIEW)
        self.assertNotEqual(result.exit_code, 0)

    def test_integer_and_string_ids_do_not_join(self):
        sources = make_sources(
            [{"request_id": 504, "status": 504}],
            [{"req": "504", "event": "TimeoutError", "line": 42}],
        )
        plan = plan_request_disclosure(sources)
        self.assertIs(plan.status, SectionStatus.REVIEW)
        self.assertEqual(plan.answer_count, 0)


if __name__ == "__main__":
    unittest.main()

