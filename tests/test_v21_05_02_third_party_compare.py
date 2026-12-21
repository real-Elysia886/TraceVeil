"""Independent protocol, privacy, and CLI regressions for third-party comparison."""

from __future__ import annotations

from dataclasses import FrozenInstanceError, replace
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from traceveil.v2.contracts import InputKind
from traceveil.v2.third_party_adapter import (
    ExternalCandidateEntry,
    ThirdPartyAdapterError,
    compare_baselines_and_third_party,
    load_comparison_sources,
    load_public_case504_sources,
    probe_local_python_tool,
    probe_presidio_offline,
    read_local_comparison_file,
    register_comparison_protocol,
)


PROJECT = Path(__file__).resolve().parents[1]
CASE504 = PROJECT / "src" / "traceveil" / "v2" / "data" / "case504"
CLI = PROJECT / "scripts" / "compare_third_party.py"
SECRETS = ("DEMO_ONLY_NOT_A_CREDENTIAL", "r-17", "r-28", "demo_user")


def _rows(*, extras: dict[int, dict] | None = None) -> list[dict]:
    rows = [
        {"source": 1, "record": 1, "request_id": "EXT_R1", "status": 504, "authorization": "<REDACTED>"},
        {"source": 1, "record": 2, "request_id": "EXT_R2", "status": 200},
        {"source": 2, "record": 1, "req": "EXT_R1", "event": "TimeoutError", "line": 42, "file_id": "FILE_01"},
        {"source": 2, "record": 2, "req": "EXT_R2", "event": "RetryOK", "line": 88},
    ]
    for index, values in (extras or {}).items():
        rows[index].update(values)
    return rows


def _jsonl(rows: list[dict]) -> bytes:
    return "".join(
        json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n"
        for row in rows
    ).encode("utf-8")


def _bundle(*, mapping_version: str = "external-bundle-v1", rows: list[dict] | None = None) -> bytes:
    selected = _rows() if rows is None else rows
    groups = [
        {"source": source_id, "records": [row for row in selected if row.get("source") == source_id]}
        for source_id in sorted({row.get("source") for row in selected if "source" in row})
    ]
    return json.dumps(
        {"mapping_version": mapping_version, "sources": groups},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")


def _entry(payload: bytes, *, sources=None, comparable: bool = True) -> ExternalCandidateEntry:
    selected_sources = tuple(load_public_case504_sources() if sources is None else sources)
    return ExternalCandidateEntry(
        candidate_id="fixture",
        sources=selected_sources,
        profile="request",
        raw_candidate_bytes=payload,
        comparable_format=comparable,
    )


def _compare(payload: bytes, *, comparable: bool = True, evidence: str = "stub_fixture") -> dict:
    sources = load_public_case504_sources()
    return compare_baselines_and_third_party(
        entries=(_entry(payload, sources=sources, comparable=comparable),),
        evidence_source=evidence,
    )


def _item(report: dict, index: int = 0) -> dict:
    return report["third_party_stream"]["items"][index]


def _all_strings(value):
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _all_strings(key)
            yield from _all_strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _all_strings(item)
    elif isinstance(value, str):
        yield value


class V210502ThirdPartyComparisonTests(unittest.TestCase):
    def test_default_report_has_public_format_and_all_baselines(self):
        report = compare_baselines_and_third_party()
        self.assertEqual(report["format"], "traceveil-v21-third-party-comparison-v1")
        self.assertEqual(report["version"], 1)
        self.assertEqual(set(report["baselines"]), set("ABCDE"))

    def test_default_simulation_covers_four_required_output_classes(self):
        report = compare_baselines_and_third_party()
        classes = {item["case_classification"] for item in report["third_party_stream"]["items"]}
        self.assertTrue({"supported_comparable", "unconvertible_unsupported", "extra_field_raw_leak", "empty_output"} <= classes)

    def test_clean_supported_output_records_both_digests_and_privacy_stages(self):
        report = _compare(_jsonl(_rows()))
        item = _item(report)
        self.assertRegex(item["raw_output_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(item["mapped_output_sha256"], r"^[0-9a-f]{64}$")
        self.assertIn(item["pre_normalization_privacy"]["status"], {"PASS", "REVIEW"})
        self.assertIn(item["post_normalization_privacy"]["status"], {"PASS", "REVIEW"})

    def test_extra_fields_leaking_multiple_original_values_fail_privacy(self):
        report = _compare(_jsonl(_rows(extras={2: {"debug_a": "r-17", "debug_b": "DEMO_ONLY_NOT_A_CREDENTIAL"}})))
        item = _item(report)
        self.assertEqual(item["privacy_status"], "FAIL")
        self.assertEqual(item["case_classification"], "extra_field_raw_leak")
        self.assertEqual(item["pre_normalization_privacy"]["status"], "FAIL")

    def test_original_value_hidden_in_unknown_nested_field_is_detected(self):
        row = _rows()[2]
        row["vendor"] = {"diagnostics": ["r-28"]}
        item = _item(_compare(_jsonl([*_rows()[:2], row, _rows()[3]])))
        self.assertEqual(item["privacy_status"], "FAIL")

    def test_json_escaped_original_value_is_detected_before_mapping(self):
        escaped = b'{"source":2,"record":1,"req":"EXT_R1","event":"TimeoutError","line":42,"note":"DEMO_ONLY_NOT_A_CRED\\u0045NTIAL"}\n'
        payload = _jsonl(_rows()[:2]) + escaped + _jsonl(_rows()[3:])
        item = _item(_compare(payload))
        self.assertEqual(item["pre_normalization_privacy"]["status"], "FAIL")

    def test_blank_output_cannot_earn_zero_residual_credit(self):
        item = _item(_compare(b"\r\n \t\n"))
        self.assertTrue(item["empty_output"])
        self.assertTrue(item["zero_residual_credit_denied"])
        self.assertFalse(item["counted_as_zero_residual"])

    def test_zero_record_bundle_cannot_earn_zero_residual_credit(self):
        empty = json.dumps({"mapping_version": "external-bundle-v1", "sources": [{"source": 1, "records": []}, {"source": 2, "records": []}]}).encode()
        item = _item(_compare(empty))
        self.assertTrue(item["empty_output"])
        self.assertTrue(item["zero_residual_credit_denied"])
        self.assertFalse(item["counted_as_zero_residual"])

    def test_unsupported_mapping_is_capability_gap_not_tool_failure(self):
        item = _item(_compare(_bundle(mapping_version="external-bundle-v99")))
        self.assertFalse(item["comparable_format"])
        self.assertFalse(item["is_tool_failure"])
        self.assertIsNotNone(item["capability_gap_reason"])
        report = _compare(_bundle(mapping_version="external-bundle-v99"))
        self.assertGreaterEqual(report["third_party_stream"]["unsupported_count"], 1)
        self.assertEqual(report["third_party_stream"]["tool_failure_count"], 0)

    def test_protocol_and_all_streams_bind_identical_public_input(self):
        report = compare_baselines_and_third_party()
        self.assertTrue(report["same_input_verified"])
        self.assertEqual(len(set(report["input_sha256s"])), 2)
        for label in ("A", "B", "C"):
            self.assertEqual(len(report["baselines"][label]["source_output_sha256s"]), 2)
            self.assertFalse(report["baselines"][label]["real_tool_execution"])
        self.assertTrue(report["baselines"]["D"]["same_candidate_bytes_as_C"])
        self.assertFalse(report["baselines"]["E"]["real_tool_execution"])
        self.assertEqual(report["c_sha256"], report["d_sha256"])
        self.assertEqual(report["baselines"]["C"]["candidate_sha256"], report["c_sha256"])

    def test_input_hash_mismatch_is_rejected(self):
        sources = load_public_case504_sources()
        protocol = register_comparison_protocol(sources)
        with self.assertRaises(ThirdPartyAdapterError) as caught:
            compare_baselines_and_third_party(sources=sources, protocol=protocol, input_sha256s=("0" * 64,))
        self.assertEqual(caught.exception.code, "comparison_input_mismatch")

    def test_source_bytes_text_mismatch_is_rejected(self):
        sources = load_public_case504_sources()
        bad = replace(sources[0], raw_text=sources[0].raw_text + "extra")
        with self.assertRaises(ThirdPartyAdapterError) as caught:
            register_comparison_protocol((bad, *sources[1:]))
        self.assertEqual(caught.exception.code, "comparison_input_mismatch")

    def test_frozen_split_is_rejected(self):
        with self.assertRaises(ThirdPartyAdapterError) as caught:
            register_comparison_protocol(load_public_case504_sources(), split="frozen")
        self.assertEqual(caught.exception.code, "frozen_split_forbidden")

    def test_protocol_fingerprint_is_stable_for_same_registration(self):
        sources = load_public_case504_sources()
        first = register_comparison_protocol(sources, tool_name="microsoft_presidio", tool_settings={"offline": True})
        second = register_comparison_protocol(sources, tool_name="microsoft_presidio", tool_settings={"offline": True})
        self.assertEqual(first.protocol_sha256, second.protocol_sha256)
        self.assertEqual(first.to_public_dict(), second.to_public_dict())

    def test_protocol_object_is_immutable(self):
        protocol = register_comparison_protocol(load_public_case504_sources())
        with self.assertRaises((FrozenInstanceError, AttributeError)):
            protocol.split = "validation"

    def test_nonmeasured_evidence_never_fills_real_result(self):
        report = _compare(_jsonl(_rows()), evidence="handwritten_synthetic")
        results = report["real_tool_results"]
        self.assertTrue(results)
        self.assertEqual(results["status"], "untested")
        self.assertFalse(results["external_comparison_completed"])
        self.assertTrue(report["simulation_results"]["simulated"])

    def test_measured_evidence_requires_local_metadata_and_version(self):
        with self.assertRaises(ThirdPartyAdapterError):
            compare_baselines_and_third_party(evidence_source="measured_local_tool")

    def test_explicit_comparison_file_read_is_bounded(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "candidate.jsonl"
            path.write_bytes(b"0123456789")
            self.assertEqual(read_local_comparison_file(path, max_bytes=10), b"0123456789")
            with self.assertRaises(ThirdPartyAdapterError) as caught:
                read_local_comparison_file(path, max_bytes=9)
            self.assertEqual(caught.exception.code, "comparison_file_too_large")

    def test_explicit_loader_rejects_directories(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(ThirdPartyAdapterError):
                read_local_comparison_file(Path(temp))

    def test_explicit_loader_rejects_symlink_when_platform_allows_creation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / "target.jsonl"
            link = root / "link.jsonl"
            target.write_bytes(b"safe")
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("symlink creation is unavailable in this environment")
            with self.assertRaises(ThirdPartyAdapterError) as caught:
                read_local_comparison_file(link)
            self.assertEqual(caught.exception.code, "symlink_input_forbidden")

    def test_explicit_loader_accepts_local_source_file(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "source.jsonl"
            path.write_bytes(b'{"request_id":"x","status":504}\n')
            sources = load_comparison_sources((path,), kind=InputKind.REQUEST_JSONL)
        self.assertEqual(len(sources), 1)
        self.assertEqual(sources[0].raw_text, '{"request_id":"x","status":504}\n')

    def test_probe_reports_are_read_only_and_unmeasured(self):
        result = probe_local_python_tool("microsoft_presidio")
        self.assertEqual(result["real_result_status"], "untested")
        self.assertFalse(result["network_used"])
        self.assertFalse(result["packages_installed"])
        presidio = probe_presidio_offline()
        self.assertEqual(presidio["real_result_status"], "untested")

    def test_public_report_contains_no_original_sensitive_values_or_paths(self):
        report = _compare(_jsonl(_rows(extras={2: {"note": "ordinary safe note"}})))
        rendered = "\n".join(_all_strings(report))
        for secret in SECRETS:
            self.assertNotIn(secret, rendered)
        self.assertNotIn(str(PROJECT), rendered)
        self.assertNotIn(str(Path.home()), rendered)

    def test_protocol_identity_contains_only_hashes_for_inputs(self):
        protocol = register_comparison_protocol(load_public_case504_sources())
        public = protocol.to_public_dict()
        for source_hash in protocol.input_sha256s:
            self.assertIn(source_hash, public["input_sha256s"])
        rendered = json.dumps(public)
        for secret in SECRETS:
            self.assertNotIn(secret, rendered)

    def test_cli_probe_mode_returns_safe_json(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(PROJECT / "src")
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run([sys.executable, str(CLI), "--probe-tool", "microsoft_presidio"], cwd=PROJECT, env=env, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        report = json.loads(result.stdout)
        self.assertEqual(report["real_result_status"], "untested")

    def test_cli_demo_mode_emits_comparison_report(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(PROJECT / "src")
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run([sys.executable, str(CLI), "--demo-comparison"], cwd=PROJECT, env=env, capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        report = json.loads(result.stdout)
        self.assertEqual(report["format"], "traceveil-v21-third-party-comparison-v1")

    def test_entries_none_requires_explicit_entries_for_measured_and_user_evidence(self):
        for evidence in ("measured_local_tool", "user_supplied_candidate"):
            with self.assertRaises(ThirdPartyAdapterError) as caught:
                compare_baselines_and_third_party(evidence_source=evidence)
            self.assertEqual(caught.exception.code, "explicit_entries_required")

    def test_privacy_failure_top_level_reasons_retain_residual_without_zero_credit(self):
        item = _item(_compare(_jsonl(_rows(extras={2: {"debug_a": "r-17"}}))))
        self.assertEqual(item["case_classification"], "extra_field_raw_leak")
        self.assertIn("original_value_residual", item["reason_codes"])
        self.assertNotIn("zero_residuals", item["reason_codes"])

    def test_empty_outputs_are_rejected_at_both_privacy_stages(self):
        clean = _item(_compare(b""))
        self.assertEqual(clean["post_normalization_privacy"]["status"], "REJECTED_EMPTY")
        self.assertIn("empty_external_output", clean["reason_codes"])

    def test_no_ground_truth_explicit_sources_sets_d_review(self):
        sources = load_public_case504_sources()
        report = compare_baselines_and_third_party(sources=tuple(replace(x, raw_text=x.raw_text + " ", raw_bytes=x.raw_bytes + b" ") for x in sources))
        d = report["baselines"]["D"]
        self.assertEqual(d["privacy_status"], "REVIEW")
        self.assertIsNone(d["independent_audit_exit_code"])
        self.assertEqual(d["preannotated_truth_spans"], 0)
        self.assertEqual(d["reason_code"], "ground_truth_spans_not_provided")

    def test_clean_unconvertible_has_format_rejection_without_zero_credit(self):
        item = _item(_compare(b"opaque synthetic vendor output", comparable=False))
        self.assertEqual(item["case_classification"], "unconvertible_unsupported")
        self.assertEqual(item["exit_code"], 3)
        self.assertEqual(item["pre_normalization_privacy"]["status"], "PASS")
        self.assertIn("external_format_or_alignment_unsupported", item["reason_codes"])
        self.assertNotIn("zero_residuals", item["reason_codes"])
        self.assertFalse(item["counted_as_zero_residual"])

    def test_unconvertible_with_original_value_preserves_privacy_failure(self):
        item = _item(_compare(b"opaque r-17 vendor output", comparable=False))
        self.assertEqual(item["case_classification"], "unconvertible_unsupported")
        self.assertEqual(item["exit_code"], 1)
        self.assertEqual(item["pre_normalization_privacy"]["status"], "FAIL")
        self.assertIn("original_value_residual", item["reason_codes"])
        self.assertIn("external_format_or_alignment_unsupported", item["reason_codes"])
        self.assertNotIn("zero_residuals", item["reason_codes"])

    def test_clean_empty_and_sensitive_zero_record_bundle_reasons(self):
        clean = _item(_compare(b""))
        self.assertEqual(clean["case_classification"], "empty_output")
        self.assertEqual(clean["exit_code"], 3)
        self.assertEqual(clean["pre_normalization_privacy"]["status"], "REJECTED_EMPTY")
        self.assertEqual(clean["post_normalization_privacy"]["status"], "REJECTED_EMPTY")
        self.assertEqual(clean["reason_codes"], ["empty_external_output"])
        self.assertFalse(clean["counted_as_zero_residual"])
        leak_bundle = json.dumps({"mapping_version":"external-bundle-v1","sources":[{"source":1,"records":[]},{"source":2,"records":[]}],"debug":"r-17"},separators=(",",":")).encode()
        leaked = _item(_compare(leak_bundle))
        self.assertTrue(leaked["empty_output"])
        self.assertEqual(leaked["case_classification"], "empty_output")
        self.assertEqual(leaked["exit_code"], 1)
        self.assertEqual(leaked["pre_normalization_privacy"]["status"], "FAIL")
        self.assertEqual(leaked["post_normalization_privacy"]["status"], "REJECTED_EMPTY")
        self.assertIn("original_value_residual", leaked["reason_codes"])
        self.assertIn("empty_external_output", leaked["reason_codes"])
        self.assertNotIn("zero_residuals", leaked["reason_codes"])

    def test_dev_first_request_simulation_includes_all_four_classes_and_leak(self):
        from traceveil.v2.bench_runner import build_split_corpus
        case = next(item for item in build_split_corpus("dev") if item.category == "request")
        report = compare_baselines_and_third_party(case=case)
        items = report["third_party_stream"]["items"]
        self.assertEqual(len(items), 4)
        self.assertEqual({item["case_classification"] for item in items}, {"supported_comparable", "unconvertible_unsupported", "extra_field_raw_leak", "empty_output"})
        leak = next(item for item in items if item["candidate_id"] == "external-3")
        self.assertEqual(leak["case_classification"], "extra_field_raw_leak")
        self.assertEqual(leak["privacy_status"], "FAIL")
        self.assertEqual(leak["exit_code"], 1)
        self.assertIn("original_value_residual", leak["reason_codes"])
        self.assertNotIn("zero_residuals", leak["reason_codes"])

    def test_cli_query_conflicts_return_invalid_arguments(self):
        env = dict(os.environ, PYTHONPATH=str(PROJECT / "src"), PYTHONDONTWRITEBYTECODE="1")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); candidate = root / "candidate.jsonl"; candidate.write_bytes(_jsonl(_rows()))
            common = [sys.executable, str(CLI), "--import-candidate", str(candidate), "--source", str(CASE504 / "gateway.jsonl"), "--source", str(CASE504 / "app.jsonl"), "--tool-name", "fixture"]
            for extra in (("--kind", "request-jsonl", "--allow-module", "requests"), ("--kind", "python-traceback", "--status", "502")):
                result = subprocess.run([*common, *extra], cwd=root, env=env, capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(json.loads(result.stdout)["error"]["code"], "invalid_arguments")

    def test_cli_import_mode_and_exclusive_output(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(PROJECT / "src")
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            candidate = root / "candidate.jsonl"
            candidate.write_bytes(_jsonl(_rows()))
            report_path = root / "report.json"
            args = [sys.executable, str(CLI), "--import-candidate", str(candidate)]
            for source in (CASE504 / "gateway.jsonl", CASE504 / "app.jsonl"):
                args.extend(("--source", str(source)))
            args.extend(("--kind", "request-jsonl", "--tool-name", "fixture", "--out", str(report_path)))
            first = subprocess.run(args, cwd=root, env=env, capture_output=True, timeout=60)
            self.assertEqual(first.returncode, 0, first.stdout.decode("utf-8", "replace") + first.stderr.decode("utf-8", "replace"))
            self.assertTrue(report_path.is_file())
            second = subprocess.run(args, cwd=root, env=env, capture_output=True, timeout=30)
            self.assertEqual(second.returncode, 2)
            self.assertEqual(json.loads(second.stdout)["error"]["code"], "output_exists")


if __name__ == "__main__":
    unittest.main()
