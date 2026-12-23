"""Independent tests for the final V2.1 performance verdict and hot paths."""

from __future__ import annotations

from collections import UserDict
import copy
import hashlib
import json
import math
import platform
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import MappingProxyType
from unittest.mock import patch

from traceveil.v2.contracts import (
    ConfidenceStatus,
    ContractError,
    Decision,
    EnvelopeFormat,
    Finding,
    FindingCategory,
    InputKind,
    Location,
    PolicyAction,
    SectionStatus,
    TextSpan,
    _freeze_json_value,
    _require_utf8_str,
    thaw_json_value,
)
from traceveil.v2.detect_entities import (
    _locate_json_field_value_span,
    detect_entities_in_record,
)
from traceveil.v2.detect_secrets import (
    ALL_HIGH_RISK_KEYS,
    _KEY_ALTERNATION,
    _KV_ASSIGN_RE,
    is_safe_placeholder,
    normalize_secret_key,
    _strip_quotes_span,
    detect_high_risk_in_record,
    detect_high_risk_in_text,
)
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.perf_bench import (
    BUDGET_PEAK_MEMORY_MIB,
    BUDGET_P95_TOTAL_MS,
    HISTORICAL_BASELINE_NOTE,
    LOCKED_SAMPLE_504_MATCH_COUNT,
    LOCKED_SAMPLE_BYTES,
    LOCKED_SAMPLE_COMBINED_SHA256,
    PerfSampleRun,
    _canonical_json_bytes,
    _perf_source_tree_sha256,
    build_1mib_representative_sample,
    compare_outputs_modulo_aliases,
    evaluate_perf_protocol,
    measure_in_current_process,
    run_locked_perf_protocol,
    verify_perf_protocol_report,
)
from traceveil.v2.service import audit_candidate, prepare_candidate
from traceveil.v2.verify_privacy import (
    _candidate_scan_views,
    _fast_native_jsonl_record_masks,
)
from traceveil.v2.verify_request import verify_request_correlation
from traceveil.v2.policy import PolicyPlan, resolve_policy
from traceveil.v2.adapter_jsonl import adapt_jsonl_source
from traceveil.v2.project import project_sources
from traceveil.v2.render import render_projection
from provenance_test_support import ephemeral_keypair, sign_document, trust_map


PROJECT = Path(__file__).resolve().parents[1]
CHECK_SCRIPT = PROJECT / "scripts/check_v21_perf.py"
OS_MEMORY_METRIC = (
    "windows_peak_working_set_mib"
    if platform.system().casefold() == "windows"
    else "posix_ru_maxrss_mib"
)


def _run_row(index: int, total: float = 1000.0, peak: float = 80.0) -> dict[str, object]:
    return PerfSampleRun(
        run_index=index,
        ok=True,
        cold_start_ms=2.0,
        parse_ms=100.0,
        project_render_ms=300.0,
        verify_ms=total - 400.0,
        total_ms=total,
        peak_memory_mib=peak,
        memory_metric=OS_MEMORY_METRIC,
    ).to_public_dict()


def _synthetic_semantic_record(**overrides):
    value = {
        "passed": True,
        "prepare_exit_code": 0,
        "audit_exit_code": 0,
        "original_match_count": LOCKED_SAMPLE_504_MATCH_COUNT,
        "residual_reason": "zero_residuals",
        "equivalent": True,
        "equivalence_reason_code": "equivalent",
        "source_bytes_sha256": "1" * 64,
        "candidate_output_sha256": "2" * 64,
        "second_candidate_output_sha256": "3" * 64,
        "audit_report_sha256": "4" * 64,
    }
    value.update(overrides)
    return value


def _make_report(rows: list[dict[str, object]] | None = None) -> dict[str, object]:
    rows = list(rows if rows is not None else (_run_row(i) for i in range(1, 31)))
    runs = [PerfSampleRun(**row) for row in rows]
    report = evaluate_perf_protocol(
        runs,
        sample_bytes=LOCKED_SAMPLE_BYTES,
        sample_sha256=LOCKED_SAMPLE_COMBINED_SHA256,
        required_valid_runs=30,
    )
    report.update(
        {
            "budgets": {
                "p95_total_ms_limit": BUDGET_P95_TOTAL_MS,
                "peak_memory_mib_limit": BUDGET_PEAK_MEMORY_MIB,
            },
            "required_valid_runs": 30,
            "semantic_validation": _synthetic_semantic_record(),
        }
    )
    report["synthetic_only"] = True
    report["meets_formal_target"] = False
    report["blocking_reasons"] = ["execution_source_unproven"]
    return report


def _check_cli(report: dict[str, object]) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as directory:
        report_path = Path(directory) / "report.json"
        report_path.write_text(json.dumps(report, allow_nan=True), encoding="utf-8")
        environment = dict(__import__("os").environ)
        environment["PYTHONPATH"] = f"{PROJECT / 'src'};{PROJECT / 'tests'}"
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, str(CHECK_SCRIPT), "--check", str(report_path)],
            cwd=PROJECT,
            env=environment,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )


def _native_candidate(record_fields: dict[str, object], *, extra_top: bool = False) -> bytes:
    record = {
        "source": 1,
        "record": 1,
        "kind": "request_record",
        "fields": record_fields,
    }
    if extra_top:
        record["extra"] = 1
    header = {
        "format": "traceveil-share-v1",
        "version": 1,
        "profile": "request",
        "question": "",
        "synthetic_demo": False,
    }
    return (
        json.dumps(header, ensure_ascii=True, separators=(",", ":"))
        + "\n"
        + json.dumps(record, ensure_ascii=True, separators=(",", ":"))
        + "\n"
    ).encode("utf-8")


class V210404PerfVerdictTests(unittest.TestCase):
    def test_staged_benchmark_matches_full_projection_and_independently_audits_originals(self):
        sources = read_sources([
            paste_input(
                '{"request_id":"req-fast-1","status":504,"authorization":"SYNTH_TOKEN_FAST_PATH"}\n',
                declared_kind=InputKind.REQUEST_JSONL,
            ),
            paste_input(
                '{"req":"req-fast-1","event":"TimeoutError","line":42,'
                '"file":"/home/synthetic_user/client.py"}\n',
                declared_kind=InputKind.REQUEST_JSONL,
            ),
        ])
        def deterministic_rng():
            sequence = [0]

            def generate(size: int) -> bytes:
                sequence[0] += 1
                return sequence[0].to_bytes(size, "big")

            return generate

        full_projection = project_sources(
            sources, allowed_basenames={"client.py"}, rng=deterministic_rng()
        )
        full_bytes = render_projection(full_projection, envelope_format=EnvelopeFormat.JSONL).payload_bytes
        full_audit = audit_candidate(sources, full_bytes, profile="request", allowed_basenames={"client.py"})

        def check_bytes_and_audit(originals, candidate, **kwargs):
            self.assertEqual(candidate, full_bytes)
            observed = audit_candidate(originals, candidate, **kwargs)
            self.assertEqual(observed.report.to_public_dict(), full_audit.report.to_public_dict())
            return observed

        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / name for name in ("gateway.jsonl", "app.jsonl")]
            for path, source in zip(paths, sources):
                path.write_bytes(source.raw_bytes)
            with (
                patch("traceveil.v2.aliasing.secrets.token_bytes", deterministic_rng()),
                patch("traceveil.v2.perf_bench.audit_candidate", side_effect=check_bytes_and_audit) as audit,
                patch("traceveil.v2.service.adapt_jsonl_source", wraps=adapt_jsonl_source) as parse,
            ):
                result = measure_in_current_process(*paths, warmup=False)
            self.assertTrue(result["ok"])
            audit.assert_called_once()
            self.assertEqual([call.args[0].raw_bytes for call in parse.call_args_list],
                             [src.raw_bytes for src in sources])

    def test_cli_check_keeps_hand_authored_locked_30_run_report_pending(self):
        result = _check_cli(_make_report())
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        parsed = json.loads(result.stdout)
        self.assertFalse(parsed["valid"])
        self.assertFalse(parsed["meets_formal_target"])
        self.assertIn("execution_source_unproven", parsed["blocking_reasons"])
        self.assertIn("external_signature_missing", parsed["blocking_reasons"])
        self.assertEqual(parsed["valid_runs"], 30)

    def test_report_signature_is_checked_against_explicit_external_trust(self):
        public_key, seed = ephemeral_keypair()
        signed = sign_document(
            _make_report(), domain_tag="perf_protocol_report_v1", seed=seed
        )
        checked = verify_perf_protocol_report(signed, trusted_public_keys=trust_map(public_key))
        self.assertEqual(checked["signature_status"], "trusted_valid")
        self.assertIn("execution_source_unproven", checked["blocking_reasons"])
        self.assertNotIn("external_signature_missing", checked["blocking_reasons"])
        self_signed = verify_perf_protocol_report(signed)
        self.assertEqual(self_signed["signature_status"], "external_signature_untrusted_key")
        self.assertIn("external_signature_untrusted_key", self_signed["blocking_reasons"])

        self_public = sign_document(
            {**_make_report(), "public_key": public_key.hex()},
            domain_tag="perf_protocol_report_v1",
            seed=seed,
        )
        rejected_self_key = verify_perf_protocol_report(self_public)
        self.assertEqual(rejected_self_key["signature_status"], "external_signature_untrusted_key")
        self.assertIn("invalid_protocol_report", rejected_self_key["blocking_reasons"])

    def test_trusted_signature_can_complete_an_otherwise_valid_protocol_report(self):
        rows = [PerfSampleRun(**_run_row(index)) for index in range(1, 31)]
        report = evaluate_perf_protocol(
            rows,
            sample_bytes=LOCKED_SAMPLE_BYTES,
            sample_sha256=LOCKED_SAMPLE_COMBINED_SHA256,
            measurement_mode="staged_isolated_subprocess",
            required_valid_runs=30,
            measurement_os=platform.system(),
        )
        report["budgets"] = {
            "p95_total_ms_limit": BUDGET_P95_TOTAL_MS,
            "peak_memory_mib_limit": BUDGET_PEAK_MEMORY_MIB,
        }
        report["required_valid_runs"] = 30
        report["semantic_validation"] = _synthetic_semantic_record()
        report["synthetic_only"] = False
        execution = []
        for index, row in enumerate(report["raw_runs"], 1):
            stdout_payload = json.dumps(row, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
            execution.append({
                "run_index": index,
                "return_code": 0,
                "stdout_sha256": hashlib.sha256(stdout_payload.encode("utf-8")).hexdigest(),
                "stdout_payload": stdout_payload,
                "source_bytes": LOCKED_SAMPLE_BYTES,
                "source_sha256": LOCKED_SAMPLE_COMBINED_SHA256,
            })
        report["run_execution_proof"] = execution
        with tempfile.TemporaryDirectory(prefix="traceveil-signed-perf-test-") as directory:
            report_path = Path(directory) / "signed-report.json"
            proof_payload = dict(report)
            report["execution_source_proof"] = {
                "format": "traceveil-v2-perf-execution-source-v1",
                "report_path": str(report_path.resolve()),
                "report_payload_sha256": hashlib.sha256(_canonical_json_bytes(proof_payload)).hexdigest(),
                "source_tree_sha256": _perf_source_tree_sha256(),
                "sample_bytes": LOCKED_SAMPLE_BYTES,
                "sample_sha256": LOCKED_SAMPLE_COMBINED_SHA256,
                "candidate_output_sha256": report["semantic_validation"]["candidate_output_sha256"],
                "audit_report_sha256": report["semantic_validation"]["audit_report_sha256"],
                "prepare_exit_code": 0,
                "audit_exit_code": 0,
                "execution_source": "traceveil.cli.prepare-audit-subprocess",
                "execution_synthetic": False,
                "run_execution_proof_sha256": hashlib.sha256(
                    _canonical_json_bytes(execution)
                ).hexdigest(),
            }
            public_key, seed = ephemeral_keypair()
            signed = sign_document(report, domain_tag="perf_protocol_report_v1", seed=seed)
            report_path.write_text(json.dumps(signed, ensure_ascii=True, sort_keys=True) + "\n", encoding="utf-8")
            checked = verify_perf_protocol_report(signed, trusted_public_keys=trust_map(public_key))
        self.assertTrue(checked["valid"], checked["blocking_reasons"])
        self.assertTrue(checked["meets_formal_target"])
        self.assertEqual(checked["signature_status"], "trusted_valid")

    def test_cli_check_rejects_a_report_with_one_row_removed(self):
        report = _make_report([_run_row(index) for index in range(1, 30)])
        result = _check_cli(report)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("insufficient_valid_runs", result.stdout)

    def test_checker_requires_ordered_unique_run_indices_and_equal_alias_rows(self):
        for mutation in ("duplicate", "skip", "reorder"):
            with self.subTest(mutation=mutation):
                report = _make_report()
                rows = report["raw_runs"]
                if mutation == "duplicate":
                    rows[5]["run_index"] = 4
                elif mutation == "skip":
                    rows[5]["run_index"] = 7
                else:
                    rows[0], rows[1] = rows[1], rows[0]
                checked = verify_perf_protocol_report(report)
                self.assertFalse(checked["valid"])
                self.assertIn("run_index_sequence_mismatch", checked["blocking_reasons"])

        report = _make_report()
        report["runs"] = copy.deepcopy(report["raw_runs"])
        report["runs"][0]["total_ms"] += 1
        checked = verify_perf_protocol_report(report)
        self.assertFalse(checked["valid"])
        self.assertIn("raw_runs_mismatch", checked["blocking_reasons"])

    def test_checker_rejects_forged_percentile_and_formal_pass_claims(self):
        report = _make_report()
        report["p95_total_ms"] = 999.0
        checked = verify_perf_protocol_report(report)
        self.assertFalse(checked["valid"])
        self.assertIn("summary_mismatch", checked["blocking_reasons"])

        rows = [_run_row(index) for index in range(1, 31)]
        rows[28]["total_ms"] = 2000.001
        rows[28]["verify_ms"] = 1600.001
        rows[29]["total_ms"] = 2400.0
        rows[29]["verify_ms"] = 2000.0
        report = _make_report(rows)
        self.assertFalse(report["meets_formal_target"])
        report["meets_formal_target"] = True
        checked = verify_perf_protocol_report(report)
        self.assertFalse(checked["valid"])
        self.assertIn("p95_time_budget_exceeded", checked["blocking_reasons"])
        self.assertIn("summary_mismatch", checked["blocking_reasons"])

    def test_checker_rejects_wrong_sample_mode_and_budget_metadata(self):
        for field_name, value, expected_reason in (
            ("sample_sha256", "0" * 64, "sample_sha256_mismatch"),
            ("measurement_mode", "microbenchmark", "non_qualifying_measurement_mode"),
        ):
            with self.subTest(field=field_name):
                report = _make_report()
                report[field_name] = value
                rows = [PerfSampleRun(**row) for row in report["raw_runs"]]
                rebuilt = evaluate_perf_protocol(
                    rows,
                    sample_bytes=report["sample_bytes"],
                    sample_sha256=report["sample_sha256"],
                    measurement_mode=report["measurement_mode"],
                    required_valid_runs=30,
                )
                report.update(rebuilt)
                report["budgets"] = {
                    "p95_total_ms_limit": BUDGET_P95_TOTAL_MS,
                    "peak_memory_mib_limit": BUDGET_PEAK_MEMORY_MIB,
                }
                report["required_valid_runs"] = 30
                report["semantic_validation"] = _synthetic_semantic_record()
                checked = verify_perf_protocol_report(report)
                self.assertFalse(checked["valid"])
                self.assertIn(expected_reason, checked["blocking_reasons"])

        report = _make_report()
        report["budgets"]["p95_total_ms_limit"] = 100000.0
        checked = verify_perf_protocol_report(report)
        self.assertFalse(checked["valid"])
        self.assertIn("budget_metadata_mismatch", checked["blocking_reasons"])

    def test_checker_rejects_timeout_missing_os_metric_and_invalid_numbers(self):
        rows = [_run_row(index) for index in range(1, 31)]
        rows[-1] = PerfSampleRun(30, False, None, None, None, None, None, None, "unavailable", "timeout").to_public_dict()
        failed = _make_report(rows)
        checked = verify_perf_protocol_report(failed)
        self.assertFalse(checked["valid"])
        self.assertIn("failed_runs_present", checked["blocking_reasons"])
        self.assertIn("insufficient_valid_runs", checked["blocking_reasons"])

        rows = [_run_row(index) for index in range(1, 31)]
        rows[3]["memory_metric"] = "missing_cli_child_memory_metric"
        no_os_memory = _make_report(rows)
        checked = verify_perf_protocol_report(no_os_memory)
        self.assertFalse(checked["valid"])
        self.assertIn("missing_os_memory_metric", checked["blocking_reasons"])

        rows = [_run_row(index) for index in range(1, 31)]
        rows[4]["total_ms"] = math.inf
        invalid_number = _make_report(rows)
        checked = verify_perf_protocol_report(invalid_number)
        self.assertFalse(checked["valid"])
        self.assertIn("missing_required_metrics", checked["blocking_reasons"])

    def test_checker_rejects_peak_memory_above_limit(self):
        rows = [_run_row(index) for index in range(1, 31)]
        rows[12]["peak_memory_mib"] = 200.001
        report = _make_report(rows)
        checked = verify_perf_protocol_report(report)
        self.assertFalse(checked["valid"])
        self.assertIn("peak_memory_budget_exceeded", checked["blocking_reasons"])

    def test_checker_reports_invalid_mode_and_platform_without_assuming_the_local_os(self):
        for name, value, reason in (
            ("measurement_mode", "unknown", "invalid_measurement_mode"),
            ("measurement_mode", [], "invalid_measurement_mode"),
            ("measurement_platform", "unknown", "unsupported_measurement_platform"),
        ):
            with self.subTest(field=name, value=value):
                report = _make_report()
                report[name] = value
                checked = verify_perf_protocol_report(report)
                self.assertFalse(checked["valid"])
                self.assertFalse(checked["meets_formal_target"])
                self.assertIn(reason, checked["blocking_reasons"])
                self.assertIsNone(checked["recomputed"])

    def test_checker_rejects_stage_sum_overflow_even_when_all_values_are_finite(self):
        report = _make_report()
        report["raw_runs"][0].update(parse_ms=1e308, verify_ms=1e308)
        checked = verify_perf_protocol_report(report)
        self.assertFalse(checked["valid"])
        self.assertIn("stage_total_mismatch", checked["blocking_reasons"])
        self.assertEqual(checked["recomputed"]["valid_runs"], 29)

    def test_mocked_formal_runner_retains_all_thirty_process_rows(self):
        with patch(
            "traceveil.v2.perf_bench._run_one_isolated_subprocess",
            side_effect=lambda index, *args, **kwargs: PerfSampleRun(
                index, True, 2.0, 100.0, 300.0, 600.0, 1000.0, 80.0, OS_MEMORY_METRIC
            ),
        ) as runner:
            report = run_locked_perf_protocol(runs=30, timeout=120, project_src=PROJECT / "src")
        self.assertEqual(runner.call_count, 30)
        self.assertEqual(len(report["raw_runs"]), 30)
        self.assertEqual([run["run_index"] for run in report["raw_runs"]], list(range(1, 31)))
        self.assertFalse(report["meets_formal_target"])
        self.assertIn("execution_source_unproven", report["blocking_reasons"])
        self.assertEqual(report["sample_sha256"], LOCKED_SAMPLE_COMBINED_SHA256)

    def test_ascii_contract_fast_path_preserves_unicode_and_custom_mappings(self):
        self.assertEqual(_require_utf8_str("plain-ascii"), "plain-ascii")
        with self.assertRaises(ContractError) as caught:
            _require_utf8_str("isolated-\ud800")
        self.assertEqual(caught.exception.code, "invalid_unicode")

        custom = UserDict({"nested": ["value", 3]})
        frozen = _freeze_json_value(custom)
        self.assertEqual(dict(frozen), {"nested": ("value", 3)})
        self.assertIsInstance(frozen, MappingProxyType)
        self.assertEqual(thaw_json_value(frozen), {"nested": ["value", 3]})

    def test_secret_assignment_regex_fast_pattern_matches_reference_matrix(self):
        old_pattern = __import__("re").compile(
            rf"(?i)(?<![A-Za-z0-9_-])"
            rf"(?P<qkey>\"(?:{_KEY_ALTERNATION})\"|'(?:{_KEY_ALTERNATION})'|(?P<bare>{_KEY_ALTERNATION}))"
            rf"\s*(?P<sep>[:=])\s*"
            rf"(?P<val>\"(?:[^\"\\\r\n]|\\.)*\"|'(?:[^'\\\r\n]|\\.)*'|"
            rf"\[(?:REMOVED|REDACTED)\]|<(?:REMOVED|REDACTED)>|"
            rf"(?:Bearer|Basic|Token|Digest)\s+[A-Za-z0-9._~+/=-]{{4,}}|"
            rf"[^\s,;}}\]\)\"']+)"
        )

        samples = (
            '"password": "value"',
            "'password' = 'value'",
            "password=value",
            "DB-PASSWORD: abc123",
            '"password=value',
            "'password=value",
            'PASSWORD=value',
            "notapassword=value",
        )
        for text in samples:
            with self.subTest(text=text):
                old = [(m.span(), normalize_secret_key(m.group("qkey")), m.group("val")) for m in old_pattern.finditer(text)]
                new = [(m.span(), normalize_secret_key(m.group("qkey")), m.group("val")) for m in _KV_ASSIGN_RE.finditer(text)]
                self.assertEqual(new, old)

    def test_entity_prefilter_keeps_ip_email_host_and_path_detection(self):
        from traceveil.v2.detect_entities import detect_entities_in_text

        cases = (
            ("request_id=synth-req-123", set()),
            ("user@example.com", {FindingCategory.EMAIL, FindingCategory.HOST}),
            ("connection to 2001:db8::1", {FindingCategory.IP_ADDRESS}),
            ("connection to 2001:0db8:0000:0000:0000:0000:0000:0001", {FindingCategory.IP_ADDRESS}),
            ("path /home/synthetic_user/client.py", {FindingCategory.PATH_PREFIX, FindingCategory.FILENAME}),
        )
        for text, expected in cases:
            with self.subTest(text=text):
                actual = {finding.category for finding in detect_entities_in_text(text)}
                self.assertEqual(actual, expected)

    def test_secret_two_pass_scanner_matches_legacy_assignment_boundaries(self):
        legacy = __import__("re").compile(
            rf"(?i)(?<![A-Za-z0-9_-])"
            rf"(?P<qkey>\"(?:{_KEY_ALTERNATION})\"|'(?:{_KEY_ALTERNATION})'|(?P<bare>{_KEY_ALTERNATION}))"
            rf"\s*(?P<sep>[:=])\s*"
            rf"(?P<val>\"(?:[^\"\\\r\n]|\\.)*\"|"
            rf"'(?:[^'\\\r\n]|\\.)*'|"
            rf"\[(?:REMOVED|REDACTED)\]|<(?:REMOVED|REDACTED)>|"
            rf"(?:Bearer|Basic|Token|Digest)\s+[A-Za-z0-9._~+/=-]{{4,}}|"
            rf"[^\s,;}}\]\)\"']+)"
        )
        samples = (
            '"password": "value"',
            "'password' = 'value'",
            "password=value",
            '"password=value',
            '"password": "token=secret"',
            "foo:password=secret",
            "x_api-key: secret",
            "x-api_key: secret",
            "x-api-key: secret",
            "x_api_key: secret",
            "Authorization: Bearer abcdefghijk",
            "api_key=[REMOVED]",
        )
        for text in samples:
            with self.subTest(text=text):
                expected = []
                for match in legacy.finditer(text):
                    norm_key = normalize_secret_key(match.group("qkey"))
                    raw_value = match.group("val")
                    if norm_key not in ALL_HIGH_RISK_KEYS or is_safe_placeholder(raw_value):
                        continue
                    value_start, value_end = _strip_quotes_span(text, *match.span("val"))
                    if value_end <= value_start:
                        continue
                    rule_id = (
                        "secret.auth_header"
                        if norm_key in {
                            "authorization", "proxy_authorization", "x_api_key",
                            "x_auth_token", "auth_header", "auth_token",
                        }
                        else "secret.key_value"
                    )
                    expected.append((value_start, value_end, rule_id, norm_key))
                actual = []
                for finding in detect_high_risk_in_text(text):
                    if finding.rule_id in {"secret.key_value", "secret.auth_header"}:
                        span = finding.location.span
                        actual.append((span.start, span.end, finding.rule_id, finding.scope))
                self.assertEqual(actual, expected)

    def test_policy_nonoverlap_fast_path_matches_singleton_resolution_contract(self):
        findings = (
            Finding(
                "FIND-3", Location(2, 1, 4, TextSpan(20, 24, 120, 124)),
                FindingCategory.CREDENTIAL, "secret.key_value", ConfidenceStatus.CONFIRMED,
                PolicyAction.REMOVE,
            ),
            Finding(
                "FIND-2", Location(1, 2, 3, TextSpan(1, 5, 101, 105)),
                FindingCategory.USER_IDENTITY, "entity.user_field", ConfidenceStatus.CONFIRMED,
                PolicyAction.ALIAS,
            ),
            Finding(
                "FIND-1", Location(1, 1, 2, TextSpan(10, 14, 10, 14)),
                FindingCategory.EMAIL, "entity.email", ConfidenceStatus.CONFIRMED,
                PolicyAction.REMOVE,
            ),
        )
        actual = resolve_policy(findings, source_lengths={1: 200, 2: 200})
        expected = PolicyPlan(
            status=SectionStatus.PASS,
            decisions=(
                Decision(
                    "DEC-1-1-0001", Location(1, 1, 2, TextSpan(10, 14)),
                    PolicyAction.REMOVE, FindingCategory.EMAIL, ("entity.email",), "auto_remove",
                ),
                Decision(
                    "DEC-1-2-0002", Location(1, 2, 3, TextSpan(1, 5)),
                    PolicyAction.ALIAS, FindingCategory.USER_IDENTITY, ("entity.user_field",), "auto_alias",
                ),
                Decision(
                    "DEC-2-1-0003", Location(2, 1, 4, TextSpan(20, 24)),
                    PolicyAction.REMOVE, FindingCategory.CREDENTIAL, ("secret.key_value",), "auto_remove",
                ),
            ),
            issues=(),
            reason_codes=("policy_resolved",),
        )
        self.assertEqual(actual, expected)

    def test_secret_and_entity_json_string_fast_paths_preserve_spans(self):
        simple_line = '{"password":"abc12345"}'
        with patch("traceveil.v2.detect_secrets.json.dumps", side_effect=AssertionError("unexpected dumps")):
            secret_hits = detect_high_risk_in_record({"password": "abc12345"}, simple_line)
        self.assertTrue(secret_hits)

        escaped_line = '{"password":"abc\\u0031\\u0032"}'
        with patch("traceveil.v2.detect_secrets.json.dumps", wraps=json.dumps) as json_dumps:
            escaped_hits = detect_high_risk_in_record({"password": "abc12"}, escaped_line)
        self.assertTrue(escaped_hits)
        self.assertGreaterEqual(json_dumps.call_count, 1)

        cases = (
            ('{"user":"alice"}', "user", "alice"),
            (json.dumps({"user": '雪"quoted'}, ensure_ascii=False), "user", '雪"quoted'),
            (json.dumps({"user": "雪"}, ensure_ascii=True), "user", "雪"),
        )
        for raw, key, value in cases:
            with self.subTest(raw=raw):
                span = _locate_json_field_value_span(raw, key, value)
                self.assertIsNotNone(span)
                start, end = span
                self.assertGreaterEqual(start, 0)
                self.assertGreater(end, start)
                if value.isascii() and all(ord(char) >= 32 and char not in '\\"' for char in value):
                    self.assertEqual(raw[start:end], value)
                hits = detect_entities_in_record({key: value}, raw)
                self.assertTrue(any(hit.rule_id == "entity.user_field" for hit in hits))

    def test_privacy_flat_json_fast_masker_matches_full_node_path(self):
        payload = _native_candidate(
            {"request": "alias-a", "event": "TimeoutError", "line": 42, "message": "雪\"value"}
        )
        from traceveil.v2.candidate_parser import parse_external_candidate
        parsed = parse_external_candidate(payload, expected_positions={(1, 1)})
        raw_text = payload.decode("utf-8")
        with patch(
            "traceveil.v2.verify_privacy._fast_native_jsonl_record_masks",
            wraps=_fast_native_jsonl_record_masks,
        ) as fast_path:
            optimized = _candidate_scan_views(parsed, raw_text, include_short_views=False)
        self.assertEqual(fast_path.call_count, 1)
        with patch("traceveil.v2.verify_privacy._fast_native_jsonl_record_masks", return_value=None):
            fallback = _candidate_scan_views(parsed, raw_text, include_short_views=False)
        self.assertEqual(optimized, fallback)

    def test_privacy_flat_json_fast_path_falls_back_on_nested_or_extra_root_data(self):
        payload = _native_candidate({"request": "alias-a", "event": "TimeoutError", "line": 42})
        from traceveil.v2.candidate_parser import parse_external_candidate
        parsed = parse_external_candidate(payload, expected_positions={(1, 1)})
        record = parsed.records[0]
        extra_line = '{"source":1,"record":1,"kind":"request_record","fields":{"request":"alias-a"},"extra":1}'
        nested_line = '{"source":1,"record":1,"kind":"request_record","fields":{"request":{"nested":"alias-a"}}}'
        self.assertIsNone(_fast_native_jsonl_record_masks(extra_line, 0, record, ()))
        self.assertIsNone(_fast_native_jsonl_record_masks(nested_line, 0, record, ()))

    def test_synthetic_report_recomputes_and_remains_distinguished(self):
        runs = [PerfSampleRun(**_run_row(index, total=6950.0 + index, peak=72.355)) for index in range(1, 31)]
        recomputed = evaluate_perf_protocol(
            runs,
            sample_bytes=LOCKED_SAMPLE_BYTES,
            sample_sha256=None,
            expected_sample_sha256=None,
        )
        self.assertEqual(recomputed["valid_runs"], 30)
        self.assertEqual(recomputed["p95_total_ms"], 6979.0)
        self.assertEqual(recomputed["max_peak_memory_mib"], 72.355)
        self.assertFalse(recomputed["meets_formal_target"])
        self.assertIn("p95_time_budget_exceeded", recomputed["blocking_reasons"])
        self.assertIn("v2-20261217", HISTORICAL_BASELINE_NOTE)
        self.assertNotEqual(recomputed["machine"]["python"], "")

    def test_locked_sample_outputs_audit_and_match_semantically(self):
        gateway, app = build_1mib_representative_sample(target_bytes=LOCKED_SAMPLE_BYTES)
        sources = read_sources(
            [
                paste_input(gateway.decode("utf-8"), declared_kind=InputKind.REQUEST_JSONL),
                paste_input(app.decode("utf-8"), declared_kind=InputKind.REQUEST_JSONL),
            ]
        )
        options = {
            "envelope_format": EnvelopeFormat.JSONL,
            "profile": "request",
            "allowed_basenames": {"client.py"},
        }
        first = prepare_candidate(sources, **options)
        second = prepare_candidate(sources, **options)
        self.assertEqual(first.exit_code, 0)
        self.assertEqual(second.exit_code, 0)
        self.assertIsNotNone(first.snapshot)
        self.assertIsNotNone(second.snapshot)
        first_bytes = first.snapshot.payload_bytes
        second_bytes = second.snapshot.payload_bytes
        comparison = compare_outputs_modulo_aliases(first.report, first_bytes, second.report, second_bytes)
        self.assertTrue(comparison["equivalent"], comparison)

        audited = audit_candidate(sources, first_bytes, profile="request", allowed_basenames={"client.py"})
        self.assertEqual(audited.exit_code, 0)
        request = verify_request_correlation(sources, audited.parsed_candidate)
        self.assertEqual(request.original_match_count, LOCKED_SAMPLE_504_MATCH_COUNT)
        self.assertEqual(audited.report.privacy.reason_codes, ("zero_residuals",))


if __name__ == "__main__":
    unittest.main()
