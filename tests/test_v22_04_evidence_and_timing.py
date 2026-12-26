"""V22-04 adversarial evidence and timing checks using temporary synthetic data."""

from __future__ import annotations

from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import platform
import tempfile
import unittest

from traceveil.v2.bench_spec import BENCH_MANIFEST_VERSION, GroundTruthCase, GroundTruthSpan
from traceveil.v2.perf_bench import (
    LOCKED_SAMPLE_BYTES,
    LOCKED_SAMPLE_COMBINED_SHA256,
    PerfSampleRun,
    build_1mib_representative_sample,
    compare_outputs_modulo_aliases,
    evaluate_perf_protocol,
    summarize_perf_runs,
    verify_perf_protocol_report,
)
from traceveil.v2.release_bench import (
    compute_file_sha256,
    compute_release_content_digests,
    release_policy_config,
    run_release_benchmark,
    verify_release_history_evidence,
)
from traceveil.v2.release_gate import GateEvidence, evaluate_release_gate
from traceveil.v2.contracts import (
    ConfidenceStatus,
    EnvelopeFormat,
    Finding,
    FindingCategory,
    InputKind,
    Location,
    PolicyAction,
    TextSpan,
)
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.service import audit_candidate, prepare_candidate
from traceveil.v2.policy import resolve_policy
from traceveil.v2.verify_privacy import _SensitiveTarget, _TargetAutomaton, _matches_in_text
from traceveil.v2.verify_request import verify_request_correlation
from provenance_test_support import ephemeral_keypair, sign_document, trust_map

_CASE_EVIDENCE: list[dict[str, object]] = []
_PLATFORM_MEMORY = {
    "windows": "windows_peak_working_set_mib",
    "linux": "posix_ru_maxrss_mib",
    "darwin": "posix_ru_maxrss_mib",
    "macos": "posix_ru_maxrss_mib",
}


def _sha(value: object) -> str:
    data = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _record_case(case_id: str, inputs: object, output: object, *, return_state: str) -> None:
    _CASE_EVIDENCE.append({
        "case_id": case_id,
        "input_sha256": _sha(inputs),
        "output_sha256": _sha(output),
        "process_exit_code": None,
        "return_state": return_state,
        "key_fields": output,
    })


def _case() -> GroundTruthCase:
    secret = "SYNTH_V2204_AUTHORIZATION_VALUE"
    gateway = '{"request_id":"r-v2204","status":504,"authorization":"' + secret + '"}\n'
    app = '{"req":"r-v2204","event":"TimeoutError","line":42}\n'
    start = gateway.index(secret)
    return GroundTruthCase(
        case_id="case-2204-a",
        family_id="request-2204-a",
        split="frozen",
        category="request",
        version=BENCH_MANIFEST_VERSION,
        seed=2204,
        sources=(gateway, app),
        sensitive_spans=(GroundTruthSpan(1, start, start + len(secret), "credential"),),
        preserved_fields=("status", "event", "line"),
        applicable_queries=("request_504",),
        expected_answers=(("G1", "A1", "TimeoutError", 42),),
        expected_exit_code=0,
        synthetic=True,
    )


def _suite_payload(case: GroundTruthCase, *, is_mock_suite: bool) -> dict[str, object]:
    return {
        "suite": "mechanism-suite-v2",
        "is_mock_suite": is_mock_suite,
        "cases": [{
            "case_id": case.case_id,
            "family_id": case.family_id,
            "split": case.split,
            "category": case.category,
            "version": case.version,
            "seed": case.seed,
            "sources": list(case.sources),
            "sensitive_spans": [{
                "source": span.source,
                "start": span.start,
                "end": span.end,
                "category": span.category,
            } for span in case.sensitive_spans],
            "preserved_fields": list(case.preserved_fields),
            "applicable_queries": list(case.applicable_queries),
            "expected_answers": [list(answer) for answer in case.expected_answers],
            "expected_exit_code": case.expected_exit_code,
            "synthetic": True,
        }],
    }


def _write_manifest(root: Path, *, is_mock_suite: bool = True) -> Path:
    case = _case()
    suite = root / "frozen-suite.json"
    suite.write_text(json.dumps(_suite_payload(case, is_mock_suite=is_mock_suite), sort_keys=True) + "\n", encoding="utf-8")
    candidate = root / "candidate.bin"
    candidate.write_bytes(b"TraceVeil local candidate A\n")
    digests = compute_release_content_digests(
        (case,), policy_id="v2-default", candidate_files=(candidate.name,), base_dir=root,
    )
    manifest = {
        "manifest_version": 2,
        "candidate_version": "2.2.0-v22-04",
        "policy_id": "v2-default",
        "policy_config": release_policy_config("v2-default"),
        "suite_path": suite.name,
        "suite_fingerprint": compute_file_sha256(suite),
        "environment": "local-mechanism-run",
        "owner_approved": True,
        "is_mock_suite": is_mock_suite,
        "candidate_files": [candidate.name],
        **digests,
    }
    path = root / "release-manifest.json"
    path.write_text(json.dumps(manifest, sort_keys=True) + "\n", encoding="utf-8")
    return path


def _memory_metric(os_name: str) -> str:
    metric = _PLATFORM_MEMORY.get(os_name.casefold())
    if metric is None:
        raise ValueError("unsupported test platform")
    return metric


def _run_row(index: int, *, os_name: str | None = None, **overrides: object) -> PerfSampleRun:
    measured_os = os_name or platform.system()
    values: dict[str, object] = {
        "run_index": index,
        "ok": True,
        "cold_start_ms": 2.0,
        "parse_ms": 100.0,
        "project_render_ms": 300.0,
        "verify_ms": 600.0,
        "total_ms": 1000.0,
        "peak_memory_mib": 80.0,
        "memory_metric": _memory_metric(measured_os),
        "error_code": None,
    }
    values.update(overrides)
    return PerfSampleRun(**values)


@lru_cache(maxsize=1)
def _live_semantic_validation() -> dict[str, object]:
    gateway, app = build_1mib_representative_sample(target_bytes=LOCKED_SAMPLE_BYTES)
    sources = read_sources([
        paste_input(gateway.decode("utf-8"), declared_kind=InputKind.REQUEST_JSONL),
        paste_input(app.decode("utf-8"), declared_kind=InputKind.REQUEST_JSONL),
    ])
    prepared = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL, allowed_basenames={"client.py"})
    payload = prepared.snapshot.payload_bytes if prepared.snapshot is not None else None
    audited = audit_candidate(sources, payload, profile="request", allowed_basenames={"client.py"})
    correlation = verify_request_correlation(sources, audited.parsed_candidate)
    comparison = compare_outputs_modulo_aliases(prepared.report, payload, prepared.report, payload)
    privacy_reasons = audited.report.privacy.reason_codes
    return {
        "passed": prepared.exit_code == 0 and audited.exit_code == 0 and
                  correlation.original_match_count == 506 and privacy_reasons == ("zero_residuals",) and
                  comparison.get("equivalent") is True,
        "prepare_exit_code": prepared.exit_code,
        "audit_exit_code": audited.exit_code,
        "original_match_count": correlation.original_match_count,
        "residual_reason": "zero_residuals" if privacy_reasons == ("zero_residuals",) else "residual_detected",
        "equivalent": comparison.get("equivalent") is True,
        "equivalence_reason_code": comparison.get("reason_code", "equivalent"),
        "source_bytes_sha256": hashlib.sha256(gateway + app).hexdigest(),
        "candidate_output_sha256": hashlib.sha256(payload or b"").hexdigest(),
        "second_candidate_output_sha256": hashlib.sha256(payload or b"").hexdigest(),
        "audit_report_sha256": hashlib.sha256(audited.report.to_public_json().encode("utf-8")).hexdigest(),
    }


def _protocol_report(rows: list[PerfSampleRun], *, measurement_os: str) -> dict[str, object]:
    report = evaluate_perf_protocol(
        rows,
        sample_bytes=LOCKED_SAMPLE_BYTES,
        sample_sha256=LOCKED_SAMPLE_COMBINED_SHA256,
        measurement_os=measurement_os,
    )
    report["semantic_validation"] = _live_semantic_validation()
    report["synthetic_only"] = True
    report["meets_formal_target"] = False
    report["blocking_reasons"] = list(
        dict.fromkeys((*report["blocking_reasons"], "execution_source_unproven"))
    )
    return report


def _complete_official_claim(*, digest: str, history_path: str, history_sha256: str,
                             leaked_cases: int = 0, false_passes: int = 0) -> GateEvidence:
    return GateEvidence(
        "official_frozen_bench", "2.2.0-v22-04", "release_benchmark_execution", True, True,
        {
            "is_mock_suite": False,
            "official_frozen_evidence": True,
            "evidence_tier": "official_frozen",
            "run_status": "completed",
            "leaked_cases": leaked_cases,
            "false_passes": false_passes,
        },
        candidate_digest=digest,
        history_path=history_path,
        history_sha256=history_sha256,
    )


class V2204EvidenceAndTimingTests(unittest.TestCase):
    @classmethod
    def tearDownClass(cls) -> None:
        path_text = os.environ.get("TRACEVEIL_L1_EVIDENCE_PATH")
        if path_text:
            path = Path(path_text)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"cases": _CASE_EVIDENCE}, ensure_ascii=True, sort_keys=True, indent=2) + "\n",
                            encoding="utf-8", newline="\n")
        super().tearDownClass()

    def test_residual_target_anchor_matcher_preserves_overlaps_and_boundaries(self):
        long_targets = (
            _SensitiveTarget("token", FindingCategory.SECRET, "substring", 1, 1),
            _SensitiveTarget("token-value", FindingCategory.SECRET, "substring", 1, 2),
            _SensitiveTarget("host.example", FindingCategory.HOST, "domain", 1, 3),
            _SensitiveTarget("10.20.30.40", FindingCategory.IP_ADDRESS, "ipv4", 1, 4),
            _SensitiveTarget("2001:db8::1", FindingCategory.IP_ADDRESS, "ipv6", 1, 5),
            _SensitiveTarget("abc\u200bdefgh", FindingCategory.SECRET, "substring", 1, 6),
            _SensitiveTarget("aaaa", FindingCategory.SECRET, "substring", 1, 7),
        )
        text = (
            "token-value tokenized host.example.more host.example "
            "10.20.30.40 10.20.30.400 2001:db8::1 2001:db8::1x "
            "abc\u200bdefgh aaaaa"
        )
        matcher = _TargetAutomaton(long_targets)
        expected = [
            index
            for index, target in enumerate(long_targets)
            if target.strategy == "substring" and target.value in text
            or target.strategy != "substring" and _matches_in_text(target, text)
        ]
        self.assertEqual(matcher.match_indices(text), expected)
        self.assertIsNotNone(matcher._anchor_groups)
        self.assertIn(0, matcher.match_indices(text))
        self.assertIn(1, matcher.match_indices(text))
        self.assertEqual(matcher.match_indices("HOST.EXAMPLE"), [2])
        self.assertNotIn(3, matcher.match_indices("10.20.30.400"))
        self.assertNotIn(4, matcher.match_indices("2001:db8::1a"))

        short_targets = (
            *long_targets,
            _SensitiveTarget("JWT", FindingCategory.SECRET, "substring", 1, 8),
            _SensitiveTarget("JWT", FindingCategory.SECRET, "substring", 2, 9),
        )
        separated = _TargetAutomaton(short_targets)
        self.assertEqual(separated._short_targets["JWT"], [7, 8])
        self.assertEqual(
            len(separated._anchor_groups),
            len({target.value[:4] for target in long_targets}),
        )
        self.assertEqual(
            separated.match_indices(text + " JWT"),
            [
                index
                for index, target in enumerate(short_targets)
                if target.strategy == "substring" and target.value in text + " JWT"
                or target.strategy != "substring" and _matches_in_text(target, text + " JWT")
            ],
        )

    def test_diverse_prefix_matcher_preserves_duplicate_and_overlapping_ids(self):
        targets = [
            _SensitiveTarget(
                f"{index:04x}-entity-{index}", FindingCategory.REQUEST_ID, "substring", 1, index + 1
            )
            for index in range(100)
        ]
        targets.extend((
            _SensitiveTarget("0002-entity-2-long", FindingCategory.REQUEST_ID, "substring", 1, 101),
            _SensitiveTarget("0002-entity-2", FindingCategory.SECRET, "substring", 1, 102),
        ))
        text = "0002-entity-2-long 0063-entity-99 snow 雪"
        matcher = _TargetAutomaton(targets)
        expected = [
            index for index, target in enumerate(targets)
            if target.strategy == "substring" and target.value in text
            or target.strategy != "substring" and _matches_in_text(target, text)
        ]
        self.assertGreater(len(matcher._anchor_groups), 64)
        self.assertEqual(matcher.match_indices(text), expected)

    def test_prefix_matcher_preserves_hits_across_search_strategy_boundaries(self):
        for prefix_count in (64, 65, 512, 513):
            targets = [
                _SensitiveTarget(
                    f"{index % prefix_count:04x}-request-{index:05d}",
                    FindingCategory.REQUEST_ID,
                    "substring",
                    1,
                    index + 1,
                )
                for index in range(prefix_count * 2)
            ]
            text = f"{targets[0].value} {targets[-1].value}雪"
            matcher = _TargetAutomaton(targets)
            expected = [index for index, target in enumerate(targets) if target.value in text]
            self.assertEqual(matcher.match_indices(text), expected)

    def test_few_short_targets_keep_long_targets_on_anchor_search(self):
        targets = [
            _SensitiveTarget(
                f"{index:04x}-request-{index:05d}",
                FindingCategory.REQUEST_ID,
                "substring",
                1,
                index + 1,
            )
            for index in range(1000)
        ]
        targets.extend(
            _SensitiveTarget(
                f"{chr(0x4E00 + index)}{index % 100:02x}",
                FindingCategory.SECRET,
                "substring",
                1,
                1001 + index,
            )
            for index in range(40)
        )
        text = "0002-request-2 雪00 一00"
        matcher = _TargetAutomaton(targets)
        expected = [
            index
            for index, target in enumerate(targets)
            if target.strategy == "substring" and target.value in text
            or target.strategy != "substring" and _matches_in_text(target, text)
        ]
        self.assertEqual(len(matcher._anchor_groups), 1000)
        self.assertEqual(len(matcher._short_targets), 40)
        self.assertEqual(matcher.match_indices(text), expected)

    def test_many_short_targets_keep_overlaps_in_grouped_search(self):
        targets = [
            _SensitiveTarget(
                f"{chr(0x4E00 + index // 100)}{index % 100:02x}",
                FindingCategory.SECRET,
                "substring",
                1,
                index + 1,
            )
            for index in range(130)
        ]
        targets.extend((
            _SensitiveTarget("a", FindingCategory.SECRET, "substring", 1, 131),
            _SensitiveTarget("ab", FindingCategory.SECRET, "substring", 1, 132),
            _SensitiveTarget("aba", FindingCategory.SECRET, "substring", 1, 133),
            _SensitiveTarget("ba", FindingCategory.SECRET, "substring", 1, 134),
            _SensitiveTarget("雪", FindingCategory.SECRET, "substring", 1, 135),
            _SensitiveTarget("雪a", FindingCategory.SECRET, "substring", 1, 136),
            _SensitiveTarget("a雪", FindingCategory.SECRET, "substring", 1, 137),
            _SensitiveTarget("aba", FindingCategory.SECRET, "substring", 2, 1),
        ))
        matcher = _TargetAutomaton(targets)
        self.assertIsNotNone(matcher._short_first_characters)
        self.assertEqual(
            matcher.match_indices("ababa雪ab"),
            [130, 131, 132, 133, 134, 135, 136, 137],
        )

    def test_widely_present_short_prefixes_fall_back_to_single_scan(self):
        for target_count in (512, 513):
            targets = [
                _SensitiveTarget(
                    f"{chr(0x4E00 + index)}x",
                    FindingCategory.SECRET,
                    "substring",
                    1,
                    index + 1,
                )
                for index in range(target_count)
            ]
            matcher = _TargetAutomaton(targets)
            self.assertIsNone(matcher._short_automaton)
            self.assertEqual(
                matcher.match_indices(" ".join(target.value for target in targets)),
                list(range(target_count)),
            )
            self.assertEqual(matcher._short_automaton is not None, target_count == 513)

    def test_policy_status_only_path_preserves_conflict_checks(self):
        findings = (
            Finding(
                "EN-1-1-0001",
                Location(1, 1, 1, TextSpan(0, 8)),
                FindingCategory.SECRET,
                "secret.key_value",
                ConfidenceStatus.CONFIRMED,
                PolicyAction.REMOVE,
                scope="token",
            ),
            Finding(
                "EN-1-1-0002",
                Location(1, 1, 1, TextSpan(4, 12)),
                FindingCategory.HOST,
                "entity.host",
                ConfidenceStatus.CONFIRMED,
                PolicyAction.ALIAS,
                scope="host",
            ),
        )
        full = resolve_policy(findings, source_lengths={(1, 1): 12})
        status_only = resolve_policy(
            findings,
            source_lengths={(1, 1): 12},
            _include_decisions=False,
        )
        self.assertEqual(status_only.status, full.status)
        self.assertEqual(status_only.issues, full.issues)
        self.assertEqual(status_only.reason_codes, full.reason_codes)
        self.assertEqual(status_only.decisions, ())
        self.assertTrue(full.issues)

    def test_mock_release_run_has_a_real_history_file_and_cannot_be_promoted(self):
        with tempfile.TemporaryDirectory(prefix="traceveil-v22-04-mock-chain-") as directory:
            root = Path(directory)
            manifest = _write_manifest(root)
            run = run_release_benchmark(manifest, history_dir=root / "history")
            history_path = Path(run["history_path"])
            history = json.loads(history_path.read_text(encoding="utf-8"))
            verification = verify_release_history_evidence(
                history_path,
                run["history_sha256"],
                candidate_version=run["candidate_version"],
                candidate_digest=run["content_digests"]["candidate_digest"],
            )
            self.assertEqual(run["run_status"], "completed")
            self.assertTrue(run["is_mock_suite"])
            self.assertFalse(run["official_frozen_evidence"])
            self.assertEqual(run["evidence_tier"], "mock_mechanism_only")
            self.assertEqual(verification["status"], "mock_verified")
            self.assertEqual(verification["history_sha256"], run["history_sha256"])
            claim = _complete_official_claim(
                digest=run["content_digests"]["candidate_digest"],
                history_path=str(history_path),
                history_sha256=run["history_sha256"],
            )
            gate = evaluate_release_gate(
                candidate_version=run["candidate_version"],
                candidate_digest=run["content_digests"]["candidate_digest"],
                evidence_items=(claim,),
            )
            self.assertFalse(gate["official_frozen_evidence"])
            self.assertEqual(gate["release_decision"], "pending_verification")
            self.assertIn("official_frozen_bench_history_unavailable", gate["gaps"])
            _record_case("mock_history_verified_pending", {
                "manifest_sha256": compute_file_sha256(manifest),
                "history_sha256": run["history_sha256"],
                "claimed_official": True,
                "suite_mock": history["is_mock_suite"],
            }, {"history_status": verification["status"], "decision": gate["release_decision"],
                "official": gate["official_frozen_evidence"]}, return_state=gate["release_decision"])

    def test_external_signature_is_required_for_nonmock_frozen_evidence(self):
        with tempfile.TemporaryDirectory(prefix="traceveil-v22-04-external-frozen-") as directory:
            root = Path(directory)
            manifest = _write_manifest(root, is_mock_suite=False)
            unsigned_run = run_release_benchmark(manifest, history_dir=root / "history-unsigned")
            self.assertFalse(unsigned_run["official_frozen_evidence"])
            self.assertEqual(unsigned_run["trust_status"], "external_signature_missing")
            self.assertFalse(unsigned_run["owner_approved"])
            self.assertEqual(unsigned_run["evidence_tier"], "locally_verified_unsigned")
            unsigned_verification = verify_release_history_evidence(
                unsigned_run["history_path"],
                unsigned_run["history_sha256"],
                candidate_version=unsigned_run["candidate_version"],
                candidate_digest=unsigned_run["content_digests"]["candidate_digest"],
            )
            self.assertEqual(unsigned_verification["status"], "pending")
            self.assertEqual(unsigned_verification["reason"], "external_signature_missing")
            unsigned_gate = evaluate_release_gate(
                candidate_version=unsigned_run["candidate_version"],
                candidate_digest=unsigned_run["content_digests"]["candidate_digest"],
                evidence_items=(GateEvidence(
                    "official_frozen_bench", unsigned_run["candidate_version"],
                    "release_benchmark_execution", True, True,
                    {
                        "is_mock_suite": False,
                        "official_frozen_evidence": False,
                        "evidence_tier": "locally_verified_unsigned",
                        "run_status": "completed",
                        "trust_status": unsigned_run["trust_status"],
                        "leaked_cases": 0,
                        "false_passes": 0,
                    },
                    candidate_digest=unsigned_run["content_digests"]["candidate_digest"],
                    history_path=unsigned_run["history_path"],
                    history_sha256=unsigned_run["history_sha256"],
                ),),
            )
            self.assertEqual(unsigned_gate["release_decision"], "pending_verification")
            self.assertFalse(unsigned_gate["official_frozen_evidence"])
            self.assertIn("external_signature_missing", unsigned_gate["gaps"])

            attacker_public_key, attacker_seed = ephemeral_keypair()
            unsigned_manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
            self_signed_manifest = sign_document(
                {**unsigned_manifest_data, "public_key": attacker_public_key.hex()},
                domain_tag="release_frozen_suite_v1",
                seed=attacker_seed,
            )
            manifest.write_text(json.dumps(self_signed_manifest, sort_keys=True) + "\n", encoding="utf-8")
            self_signed_manifest_run = run_release_benchmark(
                manifest, history_dir=root / "history-self-signed-manifest"
            )
            self.assertFalse(self_signed_manifest_run["official_frozen_evidence"])
            self.assertEqual(self_signed_manifest_run["trust_status"], "external_signature_missing")
            manifest.write_text(json.dumps(unsigned_manifest_data, sort_keys=True) + "\n", encoding="utf-8")
            attacker_run = run_release_benchmark(
                manifest, history_dir=root / "history-self-signed"
            )
            attacker_history = Path(attacker_run["history_path"])
            attacker_record = json.loads(attacker_history.read_text(encoding="utf-8"))
            attacker_record.update({
                "owner_approved": True,
                "official_frozen_evidence": True,
                "evidence_tier": "official_frozen",
                "public_key": attacker_public_key.hex(),
            })
            signed_attacker_history = sign_document(
                attacker_record,
                domain_tag="release_frozen_suite_v1",
                seed=attacker_seed,
            )
            attacker_history.write_text(
                json.dumps(signed_attacker_history, sort_keys=True) + "\n", encoding="utf-8"
            )
            attacker_history_sha256 = compute_file_sha256(attacker_history)
            attacker_verification = verify_release_history_evidence(
                attacker_history,
                attacker_history_sha256,
                candidate_version=attacker_run["candidate_version"],
                candidate_digest=attacker_run["content_digests"]["candidate_digest"],
            )
            self.assertFalse(attacker_run["official_frozen_evidence"])
            self.assertEqual(attacker_verification["status"], "pending")
            self.assertEqual(attacker_verification["reason"], "external_signature_untrusted_key")

            public_key, seed = ephemeral_keypair()
            trusted = trust_map(public_key)
            run = run_release_benchmark(manifest, history_dir=root / "history-signed")
            history_path = Path(run["history_path"])
            history_record = json.loads(history_path.read_text(encoding="utf-8"))
            history_record.update({
                "owner_approved": True,
                "official_frozen_evidence": True,
                "evidence_tier": "official_frozen",
            })
            signed_history = sign_document(
                history_record, domain_tag="release_frozen_suite_v1", seed=seed
            )
            history_path.write_text(json.dumps(signed_history, sort_keys=True) + "\n", encoding="utf-8")
            signed_history_sha256 = compute_file_sha256(history_path)
            verified = verify_release_history_evidence(
                history_path,
                signed_history_sha256,
                candidate_version=run["candidate_version"],
                candidate_digest=run["content_digests"]["candidate_digest"],
                trusted_public_keys=trusted,
            )
            self.assertFalse(run["is_mock_suite"])
            self.assertFalse(run["official_frozen_evidence"])
            self.assertEqual(verified["status"], "verified")
            self.assertEqual(verified["signature_status"], "trusted_valid")
            tampered_history = dict(signed_history)
            tampered_group = json.loads(json.dumps(tampered_history["group_e"]))
            tampered_group["overall"]["false_redaction_count"] += 1
            tampered_history["group_e"] = tampered_group
            history_path.write_text(json.dumps(tampered_history, sort_keys=True) + "\n", encoding="utf-8")
            tampered_verification = verify_release_history_evidence(
                history_path,
                compute_file_sha256(history_path),
                candidate_version=run["candidate_version"],
                candidate_digest=run["content_digests"]["candidate_digest"],
                trusted_public_keys=trusted,
            )
            self.assertEqual(tampered_verification["status"], "pending")
            self.assertEqual(tampered_verification["reason"], "external_signature_invalid")
            history_path.write_text(
                json.dumps(signed_history, sort_keys=True) + "\n", encoding="utf-8"
            )
            claim = _complete_official_claim(
                digest=run["content_digests"]["candidate_digest"],
                history_path=str(history_path),
                history_sha256=signed_history_sha256,
            )
            gate = evaluate_release_gate(
                candidate_version=run["candidate_version"],
                candidate_digest=run["content_digests"]["candidate_digest"],
                evidence_items=(claim,),
                trusted_public_keys=trusted,
            )
            self.assertTrue(gate["official_frozen_evidence"])
            self.assertNotIn("official_frozen_bench_history_unavailable", gate["gaps"])
            _record_case(
                "externally_signed_nonmock_suite",
                {"manifest_sha256": compute_file_sha256(manifest), "suite_is_mock": False},
                {"history_status": verified["status"], "official": verified["signature_status"] == "trusted_valid"},
                return_state=verified["status"],
            )

    def test_missing_history_untrusted_source_and_candidate_a_b_mismatch_stay_unapproved(self):
        digest = "a" * 64
        missing = Path(tempfile.gettempdir()) / "traceveil-v22-04-missing-history.json"
        self.assertFalse(missing.exists())
        missing_claim = _complete_official_claim(
            digest=digest, history_path=str(missing), history_sha256="b" * 64,
        )
        missing_gate = evaluate_release_gate(
            candidate_version="2.2.0-v22-04", candidate_digest=digest, evidence_items=(missing_claim,),
        )
        self.assertEqual(missing_gate["release_decision"], "pending_verification")
        self.assertFalse(missing_gate["official_frozen_evidence"])
        _record_case("missing_history", {"path_exists": False, "digest": digest},
                     {"decision": missing_gate["release_decision"], "official": False},
                     return_state=missing_gate["release_decision"])

        spoofed = GateEvidence(
            "official_frozen_bench", "2.2.0-v22-04", "synthetic-origin", True, True,
            {"is_mock_suite": False, "official_frozen_evidence": True, "evidence_tier": "official_frozen",
             "run_status": "completed", "leaked_cases": 0, "false_passes": 0},
            candidate_digest=digest, history_path=str(missing), history_sha256="b" * 64,
        )
        spoof_gate = evaluate_release_gate(
            candidate_version="2.2.0-v22-04", candidate_digest=digest, evidence_items=(spoofed,),
        )
        self.assertEqual(spoof_gate["release_decision"], "pending_verification")
        self.assertFalse(spoof_gate["official_frozen_evidence"])
        self.assertIn("official_frozen_bench_not_run_mock_only", spoof_gate["gaps"])
        _record_case("self_reported_synthetic_source", spoofed.to_public_dict(),
                     {"decision": spoof_gate["release_decision"], "official": False},
                     return_state=spoof_gate["release_decision"])

        with tempfile.TemporaryDirectory(prefix="traceveil-v22-04-candidate-ab-") as directory:
            root = Path(directory)
            manifest = _write_manifest(root)
            run = run_release_benchmark(manifest, history_dir=root / "history")
            candidate_file = root / "candidate.bin"
            original_digest = run["content_digests"]["candidate_digest"]
            candidate_file.write_bytes(candidate_file.read_bytes() + b"B")
            mismatch = verify_release_history_evidence(
                run["history_path"], run["history_sha256"],
                candidate_version=run["candidate_version"], candidate_digest=original_digest,
            )
            self.assertEqual(mismatch["status"], "invalid")
            self.assertEqual(mismatch["reason"], "candidate_digest_mismatch")
            _record_case("candidate_a_b_one_byte_change", {
                "manifest_candidate_digest": original_digest,
                "current_candidate_sha256": compute_file_sha256(candidate_file),
            }, {"history_status": mismatch["status"], "reason": mismatch["reason"]},
                return_state=mismatch["status"])

    def test_history_byte_tampering_and_severe_failure_block_before_gaps(self):
        with tempfile.TemporaryDirectory(prefix="traceveil-v22-04-history-tamper-") as directory:
            root = Path(directory)
            manifest = _write_manifest(root)
            run = run_release_benchmark(manifest, history_dir=root / "history")
            history_path = Path(run["history_path"])
            history_path.write_bytes(history_path.read_bytes() + b" ")
            integrity = verify_release_history_evidence(
                history_path, run["history_sha256"], candidate_version=run["candidate_version"],
                candidate_digest=run["content_digests"]["candidate_digest"],
            )
            self.assertEqual(integrity["status"], "invalid")
            self.assertEqual(integrity["reason"], "history_digest_mismatch")
            _record_case("history_digest_tampered", {"expected_sha256": run["history_sha256"]}, integrity,
                         return_state=integrity["reason"])

        digest = "c" * 64
        severe = GateEvidence(
            "official_frozen_bench", "2.2.0-v22-04", "release_benchmark_execution", True, False,
            {"is_mock_suite": False, "official_frozen_evidence": True, "evidence_tier": "official_frozen",
             "run_status": "failed", "leaked_cases": 1, "false_passes": 0},
            candidate_digest=digest,
            history_path=str(Path(tempfile.gettempdir()) / "traceveil-v22-04-no-history.json"),
            history_sha256="d" * 64,
        )
        gate = evaluate_release_gate(
            candidate_version="2.2.0-v22-04", candidate_digest=digest, evidence_items=(severe,),
        )
        self.assertEqual(gate["release_decision"], "blocked")
        self.assertIn("official_frozen_bench_violation", gate["blockers"])
        _record_case("privacy_failure_precedes_missing_history", severe.to_public_dict(),
                     {"decision": gate["release_decision"], "blockers": gate["blockers"]},
                     return_state=gate["release_decision"])

    def test_timing_rows_enforce_rounding_and_reject_single_bad_sample(self):
        platform_name = platform.system()
        adjacent = _protocol_report([_run_row(index, os_name=platform_name) for index in range(1, 31)],
                                    measurement_os=platform_name)
        adjacent["raw_runs"][0]["total_ms"] = 1000.002
        adjacent["runs"] = json.loads(json.dumps(adjacent["raw_runs"]))
        adjacent = evaluate_perf_protocol(
            [PerfSampleRun(**row) for row in adjacent["raw_runs"]],
            sample_bytes=LOCKED_SAMPLE_BYTES, sample_sha256=LOCKED_SAMPLE_COMBINED_SHA256,
            measurement_os=platform_name,
        )
        adjacent["semantic_validation"] = _live_semantic_validation()
        adjacent["synthetic_only"] = True
        adjacent["meets_formal_target"] = False
        adjacent["blocking_reasons"] = ["execution_source_unproven"]
        accepted = verify_perf_protocol_report(adjacent)
        self.assertFalse(accepted["valid"], accepted["blocking_reasons"])
        self.assertIn("execution_source_unproven", accepted["blocking_reasons"])
        _record_case("one_row_rounding_boundary_0_002_ms", adjacent["raw_runs"][0],
                     {"valid": accepted["valid"], "p95_total_ms": accepted["recomputed"]["p95_total_ms"]},
                     return_state="valid" if accepted["valid"] else "invalid")

        rejected_rounding_rows = [_run_row(index, os_name=platform_name) for index in range(1, 31)]
        rejected_rounding_rows[0] = _run_row(1, os_name=platform_name, total_ms=1000.005)
        rejected_rounding = _protocol_report(rejected_rounding_rows, measurement_os=platform_name)
        rejected_rounding_check = verify_perf_protocol_report(rejected_rounding)
        self.assertFalse(rejected_rounding_check["valid"])
        self.assertIn("stage_total_mismatch", rejected_rounding_check["blocking_reasons"])
        _record_case("one_row_rounding_excess_0_005_ms", rejected_rounding_rows[0].to_public_dict(),
                     {"valid": rejected_rounding_check["valid"],
                      "reasons": rejected_rounding_check["blocking_reasons"]}, return_state="invalid")

        bad_rows = [_run_row(index, os_name=platform_name) for index in range(1, 31)]
        bad_rows[0] = _run_row(1, os_name=platform_name, verify_ms=3000.0, total_ms=1000.0)
        one_bad = _protocol_report(bad_rows, measurement_os=platform_name)
        one_bad_checked = verify_perf_protocol_report(one_bad)
        self.assertFalse(one_bad_checked["valid"])
        self.assertIn("stage_total_mismatch", one_bad_checked["blocking_reasons"])
        self.assertLess(one_bad_checked["recomputed"]["valid_runs"], 30)
        _record_case("one_of_thirty_stage_total_mismatch", bad_rows[0].to_public_dict(),
                     {"valid": one_bad_checked["valid"], "reasons": one_bad_checked["blocking_reasons"],
                      "valid_runs": one_bad_checked["recomputed"]["valid_runs"]},
                     return_state="invalid")

        all_bad = [_run_row(index, os_name=platform_name, verify_ms=3000.0, total_ms=1000.0)
                   for index in range(1, 31)]
        thirty = _protocol_report(all_bad, measurement_os=platform_name)
        thirty_checked = verify_perf_protocol_report(thirty)
        self.assertFalse(thirty_checked["valid"])
        self.assertIn("stage_total_mismatch", thirty_checked["blocking_reasons"])
        _record_case("thirty_rows_parse100_project300_verify3000_total1000", {
            "row_count": len(all_bad), "first_row": all_bad[0].to_public_dict(),
        }, {"valid": thirty_checked["valid"], "reasons": thirty_checked["blocking_reasons"]},
            return_state="invalid")

    def test_source_unproven_protocol_keeps_release_gate_performance_pending(self):
        report = _protocol_report(
            [_run_row(index, os_name=platform.system()) for index in range(1, 31)],
            measurement_os=platform.system(),
        )
        recomputed = verify_perf_protocol_report(report)["recomputed"]
        evidence = GateEvidence(
            "performance",
            "2.2.0-v22-04",
            "synthetic_protocol_fixture",
            True,
            True,
            {
                "valid_runs": 30,
                "meets_time_budget": True,
                "meets_memory_budget": True,
                "protocol_report": report,
            },
        )
        gate = evaluate_release_gate(
            candidate_version="2.2.0-v22-04",
            evidence_items=(evidence,),
        )
        self.assertIn("performance_execution_source_unproven", gate["gaps"])
        self.assertNotIn("performance_protocol_invalid", gate["blockers"])
        self.assertEqual(recomputed["valid_runs"], 30)

    def test_unsigned_performance_is_pending_but_confirmed_over_budget_blocks(self):
        passing_report = _protocol_report(
            [_run_row(index, os_name=platform.system()) for index in range(1, 31)],
            measurement_os=platform.system(),
        )
        passing_summary = verify_perf_protocol_report(passing_report)
        self.assertFalse(passing_summary["meets_formal_target"])
        self.assertEqual(passing_summary["signature_status"], "external_signature_missing")
        pending_gate = evaluate_release_gate(
            candidate_version="2.2.0-v22-04",
            evidence_items=(GateEvidence(
                "performance", "2.2.0-v22-04", "local-diagnostic", True, True,
                {"valid_runs": 30, "meets_time_budget": True, "meets_memory_budget": True,
                 "protocol_report": passing_report},
            ),),
        )
        self.assertEqual(pending_gate["technical_status"], "pending_verification")
        self.assertIn("performance_external_signature_missing", pending_gate["gaps"])
        self.assertEqual(pending_gate["blockers"], [])

        over_budget_rows = [
            _run_row(index, os_name=platform.system(), project_render_ms=1900.0, total_ms=2600.0)
            for index in range(1, 31)
        ]
        over_budget_report = _protocol_report(over_budget_rows, measurement_os=platform.system())
        blocked_gate = evaluate_release_gate(
            candidate_version="2.2.0-v22-04",
            evidence_items=(GateEvidence(
                "performance", "2.2.0-v22-04", "local-diagnostic", True, False,
                {"valid_runs": 30, "meets_time_budget": False, "meets_memory_budget": True,
                 "protocol_report": over_budget_report},
            ),),
        )
        self.assertEqual(blocked_gate["technical_status"], "blocked")
        self.assertIn("performance_time_budget_exceeded", blocked_gate["blockers"])

    def test_timing_rejects_negative_nonfinite_bool_text_missing_and_extra_stages(self):
        platform_name = platform.system()
        variants: list[tuple[str, dict[str, object]]] = [
            ("negative", {"parse_ms": -100.0, "project_render_ms": 500.0, "verify_ms": 600.0, "total_ms": 1000.0}),
            ("nan", {"verify_ms": float("nan")}),
            ("infinity", {"verify_ms": float("inf")}),
            ("boolean", {"verify_ms": True}),
            ("numeric_text", {"verify_ms": "600.0"}),
        ]
        for label, overrides in variants:
            with self.subTest(label=label):
                runs = [_run_row(index, os_name=platform_name) for index in range(1, 31)]
                runs[0] = _run_row(1, os_name=platform_name, **overrides)
                report = _protocol_report(runs, measurement_os=platform_name)
                checked = verify_perf_protocol_report(report)
                self.assertFalse(checked["valid"])
                self.assertIn("missing_required_metrics", checked["blocking_reasons"])
                _record_case(f"invalid_timing_{label}", runs[0].to_public_dict(),
                             {"valid": checked["valid"], "reasons": checked["blocking_reasons"]},
                             return_state="invalid")

        for label, mutate in (
            ("missing_stage", lambda row: row.pop("project_render_ms")),
            ("extra_stage", lambda row: row.update({"project_render_duplicate_ms": 300.0})),
        ):
            report = _protocol_report([_run_row(index, os_name=platform_name) for index in range(1, 31)],
                                      measurement_os=platform_name)
            mutate(report["raw_runs"][0])
            report["runs"] = json.loads(json.dumps(report["raw_runs"]))
            checked = verify_perf_protocol_report(report)
            self.assertFalse(checked["valid"])
            self.assertIn("missing_required_metrics", checked["blocking_reasons"])
            _record_case(f"invalid_timing_{label}", report["raw_runs"][0],
                         {"valid": checked["valid"], "reasons": checked["blocking_reasons"]},
                         return_state="invalid")

    def test_platform_memory_api_mapping_and_verifier_metadata_are_strict(self):
        pairs = (
            ("Windows", "windows_peak_working_set_mib"),
            ("Linux", "posix_ru_maxrss_mib"),
            ("Darwin", "posix_ru_maxrss_mib"),
            ("wInDoWs", "windows_peak_working_set_mib"),
        )
        for os_name, metric in pairs:
            with self.subTest(os=os_name):
                rows = [_run_row(index, os_name=os_name, memory_metric=metric) for index in range(1, 31)]
                report = _protocol_report(rows, measurement_os=os_name)
                checked = verify_perf_protocol_report(report)
                self.assertFalse(checked["valid"], checked["blocking_reasons"])
                self.assertIn("execution_source_unproven", checked["blocking_reasons"])
                self.assertEqual(checked["verification_machine"]["os"], platform.system())
                _record_case(f"platform_pair_{os_name}", {"measurement_platform": os_name, "memory_metric": metric},
                             {"valid": checked["valid"], "verification_machine": checked["verification_machine"]},
                             return_state="pending")

        for os_name, wrong_metric in (
            ("Windows", "posix_ru_maxrss_mib"),
            ("Linux", "windows_peak_working_set_mib"),
            ("Darwin", "POSIX_RU_MAXRSS_MIB"),
        ):
            rows = [_run_row(index, os_name=os_name, memory_metric=wrong_metric) for index in range(1, 31)]
            report = _protocol_report(rows, measurement_os=os_name)
            checked = verify_perf_protocol_report(report)
            self.assertFalse(checked["valid"])
            self.assertIn("missing_os_memory_metric", checked["blocking_reasons"])
            _record_case(f"wrong_memory_api_{os_name}", {"measurement_platform": os_name, "memory_metric": wrong_metric},
                         {"valid": checked["valid"], "reasons": checked["blocking_reasons"]}, return_state="invalid")

        valid_report = _protocol_report(
            [_run_row(index, os_name=platform.system()) for index in range(1, 31)],
            measurement_os=platform.system(),
        )
        for field in ("os", "release", "arch", "python"):
            report = json.loads(json.dumps(valid_report))
            report["machine"].pop(field)
            checked = verify_perf_protocol_report(report)
            self.assertFalse(checked["valid"])
            self.assertIn("invalid_machine_metadata", checked["blocking_reasons"])
            _record_case(f"missing_verifier_machine_{field}", {"removed": field},
                         {"valid": checked["valid"], "reasons": checked["blocking_reasons"]},
                         return_state="invalid")

        current_platform = platform.system().casefold()
        gate_platform = "windows" if current_platform == "windows" else ("macos" if current_platform == "darwin" else "linux")
        current_machine = {
            "os": platform.system(),
            "release": platform.release(),
            "arch": platform.machine(),
            "python": platform.python_version(),
        }
        current_metric = _memory_metric(platform.system())
        matrix = GateEvidence(
            "platform_matrix", "2.2.0-v22-04", "platform-matrix", True, True,
            {"verified_platforms": [gate_platform], "platform_verifications": {
                gate_platform: {"memory_metric": current_metric, "verification_machine": current_machine},
            }},
        )
        platform_gate = evaluate_release_gate(
            candidate_version="2.2.0-v22-04", evidence_items=(matrix,), required_platforms=(gate_platform,),
        )
        self.assertNotIn(f"platform_memory_metric_mismatch:{gate_platform}", platform_gate["blockers"])
        wrong_matrix = GateEvidence(
            "platform_matrix", "2.2.0-v22-04", "platform-matrix", True, True,
            {"verified_platforms": [gate_platform], "platform_verifications": {
                gate_platform: {"memory_metric": "POSIX_RU_MAXRSS_MIB", "verification_machine": current_machine},
            }},
        )
        wrong_gate = evaluate_release_gate(
            candidate_version="2.2.0-v22-04", evidence_items=(wrong_matrix,), required_platforms=(gate_platform,),
        )
        self.assertIn(f"platform_memory_metric_mismatch:{gate_platform}", wrong_gate["blockers"])
        missing_machine = dict(current_machine)
        missing_machine.pop("arch")
        incomplete_matrix = GateEvidence(
            "platform_matrix", "2.2.0-v22-04", "platform-matrix", True, True,
            {"verified_platforms": [gate_platform], "platform_verifications": {
                gate_platform: {"memory_metric": current_metric, "verification_machine": missing_machine},
            }},
        )
        incomplete_gate = evaluate_release_gate(
            candidate_version="2.2.0-v22-04", evidence_items=(incomplete_matrix,),
            required_platforms=(gate_platform,),
        )
        self.assertIn(f"missing_platform_verification_machine:{gate_platform}", incomplete_gate["gaps"])
        _record_case("release_gate_platform_memory_and_metadata", {
            "platform": gate_platform, "expected_metric": current_metric,
            "observed_machine": current_machine,
        }, {"matching_blockers": platform_gate["blockers"], "wrong_api_blockers": wrong_gate["blockers"],
            "missing_metadata_gaps": incomplete_gate["gaps"]}, return_state="checked")

    def test_perf_summary_rejects_platform_api_and_timing_mismatch(self):
        expected = _memory_metric(platform.system())
        good = [_run_row(index, os_name=platform.system()) for index in range(1, 31)]
        normal = summarize_perf_runs(good, sample_bytes=LOCKED_SAMPLE_BYTES)
        self.assertEqual(normal["valid_runs"], 30)
        self.assertTrue(normal["budgets"]["meets_memory_budget"])
        broken = list(good)
        broken[0] = _run_row(1, os_name=platform.system(), memory_metric=(
            "posix_ru_maxrss_mib" if expected.startswith("windows_") else "windows_peak_working_set_mib"
        ))
        summary = summarize_perf_runs(broken, sample_bytes=LOCKED_SAMPLE_BYTES)
        self.assertEqual(summary["valid_runs"], 29)
        self.assertIn("memory_metric_mismatch", summary["failure_codes"])
        bad_timing = list(good)
        bad_timing[0] = _run_row(1, os_name=platform.system(), verify_ms=3000.0, total_ms=1000.0)
        timing_summary = summarize_perf_runs(bad_timing, sample_bytes=LOCKED_SAMPLE_BYTES)
        self.assertEqual(timing_summary["valid_runs"], 29)
        self.assertIn("stage_total_mismatch", timing_summary["failure_codes"])
        _record_case("perf_summary_normal_and_adjacent_failures", {
            "expected_memory_metric": expected,
            "normal_rows": [row.to_public_dict() for row in good[:2]],
            "bad_api": broken[0].to_public_dict(),
            "bad_timing": bad_timing[0].to_public_dict(),
        }, {"normal_valid_runs": normal["valid_runs"], "bad_api_valid_runs": summary["valid_runs"],
            "bad_timing_valid_runs": timing_summary["valid_runs"]}, return_state="checked")


if __name__ == "__main__":
    unittest.main()
