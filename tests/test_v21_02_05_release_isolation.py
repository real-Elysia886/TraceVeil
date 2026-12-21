"""V21-02-05 split isolation and release authorization mechanism tests.

All release-suite data here is synthetic, local, and temporary. These tests do
not load official frozen material or make official evaluation claims.
"""

from __future__ import annotations

import copy
import json
import os
from dataclasses import replace
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from traceveil.v2 import bench_families_core as families_core
from traceveil.v2 import bench_families_extra as families_extra
from traceveil.v2.bench_runner import (
    DEFAULT_BENCH_SEED,
    build_full_120_corpus,
    run_benchmark_suite,
    validate_bench_corpus,
)
from traceveil.v2.bench_spec import (
    BENCH_MANIFEST_VERSION,
    BenchSpecError,
    GroundTruthCase,
    GroundTruthSpan,
)
from traceveil.v2.release_bench import (
    compute_file_sha256,
    compute_release_content_digests,
    release_policy_config,
    run_release_benchmark,
    verify_release_history_evidence,
)
from traceveil.v2.release_gate import GateEvidence, evaluate_release_gate

PROJECT = Path(__file__).resolve().parents[1]
_DIGEST_FIELDS = (
    "inputs_digest",
    "truth_digest",
    "queries_digest",
    "policy_digest",
    "candidate_digest",
    "tool_digest",
)


def _mock_case() -> GroundTruthCase:
    marker = "SYNTH_INVALID_MARKER_RELEASE_MOCK_NOTREAL"
    gateway = (
        '{"request_id":"mock-r-1","status":504,"authorization":"'
        + marker
        + '"}\n'
    )
    app = '{"req":"mock-r-1","event":"TimeoutError","line":42}\n'
    start = gateway.index(marker)
    return GroundTruthCase(
        case_id="mock-release-001",
        family_id="mock_release_request",
        split="frozen",
        category="request",
        version=BENCH_MANIFEST_VERSION,
        seed=1,
        sources=(gateway, app),
        sensitive_spans=(
            GroundTruthSpan(1, start, start + len(marker), "credential"),
        ),
        preserved_fields=("status", "event", "line"),
        applicable_queries=("request_504",),
        expected_answers=(("G1", "A1", "TimeoutError", 42),),
        expected_exit_code=0,
        synthetic=True,
    )


def _write_suite(path: Path, case: GroundTruthCase | None = None) -> tuple[dict, str]:
    case = case or _mock_case()
    payload = {
        "suite": "temporary-mechanism-test-only",
        "is_mock_suite": True,
        "cases": [
            {
                "case_id": case.case_id,
                "family_id": case.family_id,
                "split": "frozen",
                "category": case.category,
                "version": case.version,
                "seed": case.seed,
                "sources": list(case.sources),
                "sensitive_spans": [
                    {
                        "source": span.source,
                        "start": span.start,
                        "end": span.end,
                        "category": span.category,
                    }
                    for span in case.sensitive_spans
                ],
                "preserved_fields": list(case.preserved_fields),
                "applicable_queries": list(case.applicable_queries),
                "expected_answers": [list(answer) for answer in case.expected_answers],
                "expected_exit_code": case.expected_exit_code,
                "synthetic": True,
            }
        ],
    }
    path.write_text(json.dumps(payload, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
    return payload, compute_file_sha256(path)


def _write_manifest(
    root: Path,
    *,
    candidate_version: str = "mock-mechanism-1",
    case: GroundTruthCase | None = None,
    is_mock_suite: bool = True,
) -> tuple[Path, dict[str, str]]:
    case = case or _mock_case()
    suite_path = root / f"{candidate_version}-suite.json"
    payload, fingerprint = _write_suite(suite_path, case)
    candidate_file = root / f"{candidate_version}-candidate.bin"
    candidate_file.write_bytes(b"synthetic candidate fixture\x00v1\n")
    digests = compute_release_content_digests(
        (case,),
        policy_id="v2-default",
        candidate_files=(candidate_file.name,),
        base_dir=root,
    )
    manifest = {
        "manifest_version": 2,
        "candidate_version": candidate_version,
        "policy_id": "v2-default",
        "policy_config": release_policy_config("v2-default"),
        "suite_path": suite_path.name,
        "suite_fingerprint": fingerprint,
        "environment": "temporary-synthetic-mechanism-test",
        "owner_approved": True,
        "is_mock_suite": is_mock_suite,
        "candidate_files": [candidate_file.name],
        **digests,
    }
    manifest_path = root / f"{candidate_version}-manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
    return manifest_path, payload


def _read_history(root: Path, candidate_version: str) -> dict:
    path = root / "history" / f"release-{candidate_version}.json"
    return json.loads(path.read_text(encoding="utf-8"))


class V210205ReleaseIsolationTests(unittest.TestCase):
    def test_dev_and_validation_never_call_frozen_family_generators(self):
        counts = {"core": 0, "extra": 0}
        replacements_core = {}
        replacements_extra = {}
        for family_id, generator in families_core._GENERATORS.items():
            if family_id.startswith("frozen_"):
                def counted(*args, _generator=generator, **kwargs):
                    counts["core"] += 1
                    return _generator(*args, **kwargs)

                replacements_core[family_id] = counted
        for family_id, generator in families_extra._EXTRA_GENERATORS.items():
            if family_id.startswith("frozen_"):
                def counted(*args, _generator=generator, **kwargs):
                    counts["extra"] += 1
                    return _generator(*args, **kwargs)

                replacements_extra[family_id] = counted

        with patch.dict(families_core._GENERATORS, replacements_core):
            with patch.dict(families_extra._EXTRA_GENERATORS, replacements_extra):
                for suite, expected_count, role in (
                    ("dev", 60, "dev_regression"),
                    ("validation", 20, "public_validation_regression"),
                ):
                    counts.update(core=0, extra=0)
                    report = run_benchmark_suite(suite=suite, seed=DEFAULT_BENCH_SEED)
                    self.assertEqual(counts, {"core": 0, "extra": 0})
                    self.assertEqual(report["corpus"]["accessed_case_count"], expected_count)
                    self.assertEqual(report["corpus"]["manifest_fingerprint"], "94a3b8351b10c5c8")
                    self.assertEqual(report["corpus"]["split_counts"], {"dev": 60, "validation": 20, "frozen": 40})
                    self.assertFalse(report["corpus"]["frozen_accessed"])
                    self.assertEqual(report["suite_role"], role)
                    self.assertFalse(report["official_frozen_evidence"])
                    self.assertRegex(report["corpus"]["split_content_digest"], r"^[0-9a-f]{64}$")

    def test_full_corpus_compatibility_and_split_input_validation(self):
        cases = build_full_120_corpus(seed=DEFAULT_BENCH_SEED)
        self.assertEqual(len(cases), 120)
        self.assertEqual(
            validate_bench_corpus(cases),
            ({"dev": 60, "frozen": 40, "validation": 20}, "94a3b8351b10c5c8"),
        )
        with self.assertRaisesRegex(BenchSpecError, "unsupported_split"):
            from traceveil.v2.bench_runner import build_split_corpus

            build_split_corpus("frozen-and-dev")

        from traceveil.v2.bench_runner import build_split_corpus

        for split in ("dev", "validation", "frozen"):
            expected = tuple(case for case in cases if case.split == split)
            self.assertEqual(build_split_corpus(split, seed=DEFAULT_BENCH_SEED), expected)

        clean = run_benchmark_suite("dev", seed=DEFAULT_BENCH_SEED, corpus=cases)
        changed = list(cases)
        changed[0] = replace(changed[0], sources=(changed[0].sources[0] + "\n", *changed[0].sources[1:]))
        same_seed_changed_content = run_benchmark_suite(
            "dev", seed=DEFAULT_BENCH_SEED, corpus=tuple(changed)
        )
        self.assertEqual(clean["corpus"]["manifest_fingerprint"], same_seed_changed_content["corpus"]["manifest_fingerprint"])
        self.assertNotEqual(clean["corpus"]["split_content_digest"], same_seed_changed_content["corpus"]["split_content_digest"])

    def test_release_api_requires_manifest_approval_and_nonempty_history_dir(self):
        with tempfile.TemporaryDirectory(prefix="traceveil-v21-0205-approval-") as tmp:
            root = Path(tmp)
            manifest_path, _ = _write_manifest(root)
            with self.assertRaisesRegex(BenchSpecError, "release_history_required"):
                run_release_benchmark(manifest_path, history_dir=None)
            with self.assertRaisesRegex(BenchSpecError, "release_history_required"):
                run_release_benchmark(manifest_path, history_dir="  ")
            with self.assertRaisesRegex(BenchSpecError, "release_suite_locked"):
                run_release_benchmark(None, history_dir=root / "history")

            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["owner_approved"] = False
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(BenchSpecError, "owner_approval_required"):
                run_release_benchmark(manifest_path, history_dir=root / "history")

            manifest.pop("owner_approved")
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(BenchSpecError, "incomplete_release_manifest"):
                run_release_benchmark(manifest_path, history_dir=root / "history")

    def test_cli_rejects_missing_and_empty_history_directory(self):
        with tempfile.TemporaryDirectory(prefix="traceveil-v21-0205-cli-") as tmp:
            root = Path(tmp)
            manifest_path, _ = _write_manifest(root)
            env = dict(
                os.environ,
                PYTHONPATH=str(PROJECT / "src"),
                PYTHONDONTWRITEBYTECODE="1",
                PYTHONIOENCODING="utf-8",
            )
            command = [
                sys.executable,
                "-m",
                "traceveil",
                "bench",
                "--suite",
                "release",
                "--release-manifest",
                str(manifest_path),
            ]
            missing = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(missing.returncode, 2)
            self.assertEqual(json.loads(missing.stderr)["error"]["code"], "release_history_required")

            empty = subprocess.run(
                [*command, "--history-dir", ""],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(empty.returncode, 2)
            self.assertEqual(json.loads(empty.stderr)["error"]["code"], "release_history_required")
            self.assertFalse((root / "history").exists())

            tampered = json.loads(manifest_path.read_text(encoding="utf-8"))
            tampered["tool_digest"] = "a" * 63 + "b"
            manifest_path.write_text(json.dumps(tampered), encoding="utf-8")
            digest_error = subprocess.run(
                [*command, "--history-dir", str(root / "history")],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(digest_error.returncode, 2)
            self.assertEqual(json.loads(digest_error.stderr)["error"]["code"], "tool_digest_mismatch")
            self.assertFalse((root / "history").exists())

    def test_every_required_content_digest_is_bound_and_rechecked(self):
        with tempfile.TemporaryDirectory(prefix="traceveil-v21-0205-digests-") as tmp:
            root = Path(tmp)
            manifest_path, _ = _write_manifest(root)
            original = json.loads(manifest_path.read_text(encoding="utf-8"))
            for field in _DIGEST_FIELDS:
                manifest = copy.deepcopy(original)
                manifest[field] = "f" * 63 + "e"
                manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
                with self.subTest(digest=field), self.assertRaisesRegex(BenchSpecError, f"{field}_mismatch"):
                    run_release_benchmark(manifest_path, history_dir=root / "history")
                self.assertFalse((root / "history").exists())

            missing = copy.deepcopy(original)
            missing.pop("candidate_digest")
            manifest_path.write_text(json.dumps(missing), encoding="utf-8")
            with self.assertRaisesRegex(BenchSpecError, "incomplete_release_manifest"):
                run_release_benchmark(manifest_path, history_dir=root / "history")

            invalid_placeholder = copy.deepcopy(original)
            invalid_placeholder["candidate_digest"] = "0" * 64
            manifest_path.write_text(json.dumps(invalid_placeholder), encoding="utf-8")
            with self.assertRaisesRegex(BenchSpecError, "invalid_release_manifest"):
                run_release_benchmark(manifest_path, history_dir=root / "history")

    def test_suite_and_manifest_mock_markers_must_agree(self):
        with tempfile.TemporaryDirectory(prefix="traceveil-v21-0205-mock-marker-") as tmp:
            root = Path(tmp)
            manifest_path, payload = _write_manifest(root)
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["is_mock_suite"] = False
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(BenchSpecError, "release_suite_mock_status_mismatch"):
                run_release_benchmark(manifest_path, history_dir=root / "history")
            self.assertFalse((root / "history").exists())

            suite = root / manifest["suite_path"]
            payload.pop("is_mock_suite")
            suite.write_text(json.dumps(payload), encoding="utf-8")
            manifest["is_mock_suite"] = True
            manifest["suite_fingerprint"] = compute_file_sha256(suite)
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(BenchSpecError, "release_suite_mock_status_required"):
                run_release_benchmark(manifest_path, history_dir=root / "history")
            self.assertFalse((root / "history").exists())

    def test_truth_same_seed_content_and_candidate_file_tampering_are_refused(self):
        with tempfile.TemporaryDirectory(prefix="traceveil-v21-0205-content-") as tmp:
            root = Path(tmp)
            manifest_path, suite_payload = _write_manifest(root)
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            suite_path = root / manifest["suite_path"]

            # Same seed and case identifiers with changed source bytes must fail
            # the independent input digest even if the whole-file fingerprint is
            # updated to match the modified temporary suite.
            same_seed_changed_input = copy.deepcopy(suite_payload)
            same_seed_changed_input["cases"][0]["sources"][0] = same_seed_changed_input["cases"][0]["sources"][0].replace(
                '"status":504', '"status":505'
            )
            suite_path.write_text(json.dumps(same_seed_changed_input, indent=2) + "\n", encoding="utf-8")
            manifest["suite_fingerprint"] = compute_file_sha256(suite_path)
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(BenchSpecError, "inputs_digest_mismatch"):
                run_release_benchmark(manifest_path, history_dir=root / "history")
            self.assertFalse((root / "history").exists())

            # A changed query mapping has its own denominator-independent digest.
            changed_query = copy.deepcopy(suite_payload)
            changed_query["cases"][0]["applicable_queries"] = ["request_500"]
            suite_path.write_text(json.dumps(changed_query, indent=2) + "\n", encoding="utf-8")
            manifest["suite_fingerprint"] = compute_file_sha256(suite_path)
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(BenchSpecError, "queries_digest_mismatch"):
                run_release_benchmark(manifest_path, history_dir=root / "history")
            self.assertFalse((root / "history").exists())

            # Alter expected truth by one byte and update only the whole-file fingerprint.
            suite_payload["cases"][0]["expected_answers"][0][3] = 43
            suite_path.write_text(json.dumps(suite_payload, indent=2) + "\n", encoding="utf-8")
            manifest["suite_fingerprint"] = compute_file_sha256(suite_path)
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(BenchSpecError, "truth_digest_mismatch"):
                run_release_benchmark(manifest_path, history_dir=root / "history")
            self.assertFalse((root / "history").exists())

            # Policy metadata is not caller-selectable merely by modifying the manifest.
            _write_suite(suite_path)
            manifest["suite_fingerprint"] = compute_file_sha256(suite_path)
            manifest["policy_config"]["rules_version"] = "caller-selected-placeholder"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(BenchSpecError, "policy_config_mismatch"):
                run_release_benchmark(manifest_path, history_dir=root / "history")
            self.assertFalse((root / "history").exists())

            # Restoring the suite but changing candidate file content is independent
            # of the deterministic seed and suite fingerprint.
            _write_suite(suite_path)
            manifest["suite_fingerprint"] = compute_file_sha256(suite_path)
            manifest["policy_config"] = release_policy_config("v2-default")
            candidate_file = root / manifest["candidate_files"][0]
            candidate_file.write_bytes(b"same version and seed, different candidate bytes\n")
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(BenchSpecError, "candidate_digest_mismatch"):
                run_release_benchmark(manifest_path, history_dir=root / "history")
            self.assertFalse((root / "history").exists())

    def test_input_digest_preserves_newlines_that_affect_truth_offsets(self):
        marker = "SYNTH_INVALID_MARKER_CRLF_OFFSET_NOTREAL"
        crlf_source = '{"note":"first"}\r\n{"authorization":"' + marker + '"}\r\n'
        start = crlf_source.index(marker)
        base_case = replace(
            _mock_case(),
            sources=(crlf_source,),
            sensitive_spans=(
                GroundTruthSpan(1, start, start + len(marker), "credential"),
            ),
        )
        lf_case = replace(base_case, sources=(crlf_source.replace("\r\n", "\n"),))
        with tempfile.TemporaryDirectory(prefix="traceveil-v21-0205-newline-digest-") as tmp:
            root = Path(tmp)
            candidate = root / "candidate.bin"
            candidate.write_bytes(b"explicit temporary candidate fixture\n")
            crlf = compute_release_content_digests(
                (base_case,),
                policy_id="v2-default",
                candidate_files=(candidate.name,),
                base_dir=root,
            )
            lf = compute_release_content_digests(
                (lf_case,),
                policy_id="v2-default",
                candidate_files=(candidate.name,),
                base_dir=root,
            )
        self.assertNotEqual(crlf["inputs_digest"], lf["inputs_digest"])

    def test_success_marks_mock_as_nonofficial_and_release_gate_keeps_pending(self):
        with tempfile.TemporaryDirectory(prefix="traceveil-v21-0205-mock-") as tmp:
            root = Path(tmp)
            manifest_path, _ = _write_manifest(root)
            result = run_release_benchmark(manifest_path, history_dir=root / "history")
            self.assertEqual(result["run_status"], "completed")
            self.assertTrue(result["is_mock_suite"])
            self.assertFalse(result["official_frozen_evidence"])
            self.assertEqual(result["evidence_tier"], "mock_mechanism_only")
            history = _read_history(root, "mock-mechanism-1")
            self.assertEqual(history["run_status"], "completed")
            self.assertFalse(history["official_frozen_evidence"])
            self.assertEqual(history["execution_source_proof"]["format"], "traceveil-release-execution-source-v1")
            verified = verify_release_history_evidence(
                result["history_path"],
                result["history_sha256"],
                candidate_version="mock-mechanism-1",
                candidate_digest=result["content_digests"]["candidate_digest"],
            )
            self.assertEqual(verified["status"], "mock_verified")
            self.assertEqual(verified["history_sha256"], result["history_sha256"])
            self.assertEqual(history["content_digests"].keys(), set(_DIGEST_FIELDS))

        evidence = [
            GateEvidence(
                pillar="official_frozen_bench",
                version="2.1.0",
                source="temporary-mock-run",
                measured=True,
                passed=True,
                metrics={
                    "is_mock_suite": True,
                    "official_frozen_evidence": False,
                    "evidence_tier": "mock_mechanism_only",
                    "run_status": "completed",
                    "leaked_cases": 0,
                    "false_passes": 0,
                },
            )
        ]
        gated = evaluate_release_gate(candidate_version="2.1.0", evidence_items=evidence)
        self.assertFalse(gated["official_frozen_evidence"])
        self.assertEqual(gated["technical_status"], "pending_verification")
        self.assertIn("official_frozen_bench_not_run_mock_only", gated["gaps"])

        incomplete = evaluate_release_gate(candidate_version="2.1.0", evidence_items=[])
        self.assertFalse(incomplete["official_frozen_evidence"])

        failed_history = [
            GateEvidence(
                pillar="official_frozen_bench",
                version="2.1.0",
                source="failed-history-record",
                measured=True,
                passed=True,
                metrics={
                    "is_mock_suite": False,
                    "official_frozen_evidence": True,
                    "evidence_tier": "official_frozen",
                    "run_status": "failed",
                    "leaked_cases": 0,
                    "false_passes": 0,
                },
            )
        ]
        failed_gate = evaluate_release_gate(candidate_version="2.1.0", evidence_items=failed_history)
        self.assertFalse(failed_gate["official_frozen_evidence"])
        self.assertEqual(failed_gate["technical_status"], "pending_verification")
        self.assertIn("official_frozen_bench_not_run_mock_only", failed_gate["gaps"])

        nonterminal = [
            GateEvidence(
                pillar="official_frozen_bench",
                version="2.1.0",
                source="nonterminal-history-record",
                measured=True,
                passed=True,
                metrics={
                    "is_mock_suite": False,
                    "official_frozen_evidence": True,
                    "evidence_tier": "official_frozen",
                    "run_status": "waiting",
                    "leaked_cases": 0,
                    "false_passes": 0,
                },
            )
        ]
        nonterminal_gate = evaluate_release_gate(candidate_version="2.1.0", evidence_items=nonterminal)
        self.assertFalse(nonterminal_gate["official_frozen_evidence"])
        self.assertEqual(nonterminal_gate["technical_status"], "pending_verification")

    def test_nonmock_manifest_over_mock_marked_suite_is_refused_before_history_creation(self):
        with tempfile.TemporaryDirectory(prefix="traceveil-v21-0205-synthetic-source-") as tmp:
            root = Path(tmp)
            manifest_path, suite_payload = _write_manifest(root, candidate_version="2.2.0")
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["is_mock_suite"] = False
            manifest["environment"] = "windows-11-py313"
            suite_payload["is_mock_suite"] = False
            suite_payload["suite"] = "temporary-mechanism-test-only"
            suite_path = root / manifest["suite_path"]
            suite_path.write_text(json.dumps(suite_payload, sort_keys=True) + "\n", encoding="utf-8")
            manifest["suite_fingerprint"] = compute_file_sha256(suite_path)
            manifest_path.write_text(json.dumps(manifest, sort_keys=True) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(BenchSpecError, "release_suite_mock_status_mismatch"):
                run_release_benchmark(manifest_path, history_dir=root / "history")
            self.assertFalse((root / "history").exists())

    def test_candidate_paths_must_be_canonical_and_not_symbolic_aliases(self):
        with tempfile.TemporaryDirectory(prefix="traceveil-v21-0205-candidate-path-") as tmp:
            root = Path(tmp)
            candidate = root / "candidate.bin"
            candidate.write_bytes(b"candidate A\n")
            for path in ("./candidate.bin", "nested/../candidate.bin", "nested\\candidate.bin", "C:/candidate.bin"):
                with self.subTest(path=path), self.assertRaisesRegex(BenchSpecError, "invalid_candidate_files"):
                    compute_release_content_digests(
                        (_mock_case(),), policy_id="v2-default", candidate_files=(path,), base_dir=root
                    )

    def test_gate_official_marker_uses_only_current_measured_clean_passing_evidence(self):
        official_metrics = {
            "is_mock_suite": False,
            "official_frozen_evidence": True,
            "evidence_tier": "official_frozen",
            "run_status": "completed",
            "leaked_cases": 0,
            "false_passes": 0,
        }

        stale = GateEvidence(
            pillar="official_frozen_bench",
            version="1.0.0-old",
            source="old-official-evidence",
            measured=True,
            passed=True,
            metrics=official_metrics,
        )
        stale_result = evaluate_release_gate(
            candidate_version="2.1.0",
            candidate_digest="current-digest",
            evidence_items=[stale],
        )
        self.assertFalse(stale_result["official_frozen_evidence"])
        self.assertIn(stale.to_public_dict(), stale_result["stale_evidence"])

        failed_metrics = {**official_metrics, "run_status": "failed", "leaked_cases": 1}
        failed = GateEvidence(
            pillar="official_frozen_bench",
            version="2.1.0",
            source="failed-official-run",
            measured=True,
            passed=False,
            metrics=failed_metrics,
        )
        failed_result = evaluate_release_gate(candidate_version="2.1.0", evidence_items=[failed])
        self.assertFalse(failed_result["official_frozen_evidence"])
        self.assertEqual(failed_result["technical_status"], "blocked")
        self.assertIn("official_frozen_bench_violation", failed_result["blockers"])

        unmeasured = GateEvidence(
            pillar="official_frozen_bench",
            version="2.1.0",
            source="unmeasured-official-slot",
            measured=False,
            passed=False,
            metrics=official_metrics,
        )
        unmeasured_result = evaluate_release_gate(
            candidate_version="2.1.0", evidence_items=[unmeasured]
        )
        self.assertFalse(unmeasured_result["official_frozen_evidence"])
        self.assertEqual(unmeasured_result["technical_status"], "pending_verification")

    def test_failed_and_interrupted_runs_keep_history_and_cannot_reuse_version(self):
        for interrupt in (False, True):
            with self.subTest(interrupt=interrupt), tempfile.TemporaryDirectory(prefix="traceveil-v21-0205-failure-") as tmp:
                root = Path(tmp)
                version = "mock-interrupted" if interrupt else "mock-failed"
                manifest_path, _ = _write_manifest(root, candidate_version=version)
                failure = KeyboardInterrupt() if interrupt else RuntimeError("synthetic runner crash")
                with patch("traceveil.v2.release_bench.evaluate_group_e", side_effect=failure):
                    error_type = KeyboardInterrupt if interrupt else BenchSpecError
                    with self.assertRaises(error_type):
                        run_release_benchmark(manifest_path, history_dir=root / "history")
                history = _read_history(root, version)
                self.assertEqual(history["run_status"], "interrupted" if interrupt else "failed")
                self.assertIn("content_digests", history)
                with self.assertRaisesRegex(BenchSpecError, "release_version_already_recorded"):
                    run_release_benchmark(manifest_path, history_dir=root / "history")

    def test_concurrent_same_version_only_one_run_enters_evaluator(self):
        with tempfile.TemporaryDirectory(prefix="traceveil-v21-0205-concurrent-") as tmp:
            root = Path(tmp)
            manifest_path, _ = _write_manifest(root, candidate_version="mock-concurrent")
            entered = threading.Event()
            release = threading.Event()
            results: list[tuple[str, object]] = []
            calls = {"count": 0}

            def blocking_evaluator(*_args, **_kwargs):
                calls["count"] += 1
                entered.set()
                self.assertTrue(release.wait(timeout=10))
                return type("Report", (), {"to_public_dict": lambda self: {"overall": {}}})()

            def run_once():
                try:
                    value = run_release_benchmark(manifest_path, history_dir=root / "history")
                    results.append(("ok", value))
                except BaseException as exc:
                    results.append(("error", exc))

            with patch("traceveil.v2.release_bench.evaluate_group_e", side_effect=blocking_evaluator):
                first = threading.Thread(target=run_once)
                first.start()
                self.assertTrue(entered.wait(timeout=10))
                second = threading.Thread(target=run_once)
                second.start()
                second.join(timeout=10)
                self.assertFalse(second.is_alive())
                release.set()
                first.join(timeout=10)
                self.assertFalse(first.is_alive())

            self.assertEqual(calls["count"], 1)
            self.assertEqual(sum(status == "ok" for status, _ in results), 1)
            errors = [value for status, value in results if status == "error"]
            self.assertEqual(len(errors), 1)
            self.assertIsInstance(errors[0], BenchSpecError)
            self.assertEqual(errors[0].code, "release_version_already_recorded")


if __name__ == "__main__":
    unittest.main()
