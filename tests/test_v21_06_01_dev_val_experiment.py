from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from traceveil.v2.bench_runner import (
    build_split_corpus,
    load_challenge_cases_file,
    preregister_dev_val_manifest,
    run_challenge_families,
    run_v21_dev_val_experiment,
    verify_v21_experiment_report,
)
from traceveil.v2.bench_spec import BenchSpecError


ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "scripts" / "run_v21_experiment.py"


def _case_mapping(case: object, *, case_id: str, family_id: str) -> dict[str, object]:
    return {
        "case_id": case_id,
        "family_id": family_id,
        "split": case.split,
        "category": case.category,
        "version": case.version,
        "seed": case.seed,
        "sources": list(case.sources),
        "sensitive_spans": [
            {"source": span.source, "start": span.start, "end": span.end, "category": span.category}
            for span in case.sensitive_spans
        ],
        "preserved_fields": list(case.preserved_fields),
        "applicable_queries": list(case.applicable_queries),
        "expected_answers": [list(answer) for answer in case.expected_answers],
        "expected_exit_code": case.expected_exit_code,
        "synthetic": True,
    }


def _challenge_cases() -> tuple[dict[str, object], ...]:
    dev_cases = build_split_corpus("dev")
    sources = (
        (dev_cases[0], "challenge_alpha_001", "challenge_alpha"),
        (dev_cases[1], "challenge_alpha_002", "challenge_alpha"),
        (dev_cases[10], "challenge_beta_001", "challenge_beta"),
        (dev_cases[11], "challenge_beta_002", "challenge_beta"),
    )
    return tuple(_case_mapping(case, case_id=case_id, family_id=family_id) for case, case_id, family_id in sources)


def _challenge_document(cases: tuple[dict[str, object], ...] | None = None) -> dict[str, object]:
    return {
        "format": "traceveil-v21-challenge-suite-v1",
        "suite_role": "internal_challenge_unseen",
        "cases": list(_challenge_cases() if cases is None else cases),
    }


def _write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, ensure_ascii=True, separators=(",", ":")), encoding="utf-8")


def _invoke_cli(arguments: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    for name in ("PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"):
        environment.pop(name, None)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["PYTHONUTF8"] = "1"
    return subprocess.run(
        [sys.executable, str(CLI), *arguments],
        cwd=cwd,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


class V21DevValExperimentTests(unittest.TestCase):
    def test_preregistration_digest_is_deterministic_and_checked(self) -> None:
        first = preregister_dev_val_manifest()
        second = preregister_dev_val_manifest()
        self.assertEqual(first, second)
        self.assertEqual(first["preregistration_sha256"], first["canonical_preregistration_sha256"])
        report = run_v21_dev_val_experiment()
        self.assertTrue(verify_v21_experiment_report(report, first)["valid"])
        first["splits"]["validation"]["cases"].pop()
        self.assertIn("preregistration_mismatch", verify_v21_experiment_report(report, first)["errors"])

    def test_run_shape_and_independently_recomputed_gates(self) -> None:
        report = run_v21_dev_val_experiment()
        self.assertFalse(report["frozen"])
        self.assertFalse(report["frozen_accessed"])
        self.assertFalse(report["official_frozen_evidence"])
        self.assertEqual(
            set(report["acceptance_gates"]),
            {
                "dev_supported_40_of_40",
                "dev_insufficient_20_zero_false_release",
                "val_completed_ge_18_of_20",
                "val_exact_query_ge_19_of_20",
                "val_each_family_ge_9_of_10",
                "val_4_corrected_residuals_detected",
                "zero_known_severe_false_pass",
                "no_frozen_access",
            },
        )
        self.assertTrue(all(value is True for value in report["acceptance_gates"].values()))
        self.assertEqual(report["gates"], report["acceptance_gates"])
        self.assertTrue(report["all_gates_passed"])
        self.assertEqual(verify_v21_experiment_report(report)["recomputed_gates"], report["acceptance_gates"])
        self.assertEqual(report["challenge_families"]["status"], "not_provided")
        self.assertEqual(report["challenge_families"]["families"], {})

    def test_gate_tamper_matrix(self) -> None:
        mutations = (
            ("forge_gate", lambda value: value.__setitem__("acceptance_gates", {"forged": True})),
            ("remove_gate", lambda value: value["acceptance_gates"].pop("val_each_family_ge_9_of_10")),
            ("change_gate", lambda value: value["gates"].__setitem__("dev_supported_40_of_40", False)),
            ("change_verdict", lambda value: value.__setitem__("all_gates_passed", False)),
        )
        baseline = run_v21_dev_val_experiment()
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                changed = copy.deepcopy(baseline)
                mutate(changed)
                self.assertIn("gate_verdict_mismatch", verify_v21_experiment_report(changed)["errors"])

    def test_dev_request_baselines_are_independently_audited(self) -> None:
        report = run_v21_dev_val_experiment()
        abc = report["dev"]["groups_abc"]
        self.assertEqual({key: value["group_role"] for key, value in abc.items()}, {
            "A": "uniform_mask_truth_spans",
            "B": "per_file_alias_truth_spans",
            "C": "shared_scoped_alias_truth_spans",
        })
        for summary in abc.values():
            self.assertEqual(summary["denominator"], 60)
            self.assertEqual(summary["supported_denominator"], 40)
            self.assertEqual(summary["evaluated_candidates"], 40)
            self.assertEqual(summary["unsupported_count"], 20)
            self.assertEqual(sum(summary["exit_counts"].values()), 60)
        self.assertGreater(abc["A"]["mismatch_count"], 0)
        self.assertGreater(abc["B"]["mismatch_count"], 0)
        self.assertEqual(abc["C"]["mismatch_count"], 0)
        self.assertTrue(all(summary["residual_count"] == 0 for summary in abc.values()))

    def test_dev_and_validation_groups_abc_are_recomputed_from_locked_synthetic_cases(self) -> None:
        baseline = run_v21_dev_val_experiment()
        mutations = (
            ("dev_group_a_mismatch", lambda value: value["dev"]["groups_abc"]["A"].__setitem__("mismatch_count", 999)),
            ("validation_group_b_exit_count", lambda value: value["validation"]["groups_abc"]["B"]["exit_counts"].__setitem__("0", 999)),
        )
        for label, mutate in mutations:
            with self.subTest(label=label):
                changed = copy.deepcopy(baseline)
                mutate(changed)
                result = verify_v21_experiment_report(changed)
                self.assertFalse(result["valid"])
                self.assertIn("groups_abc_recompute_mismatch", result["errors"])
                self.assertTrue(all(result["recomputed_gates"].values()))
                self.assertTrue(result["all_gates_passed"])

    def test_frozen_generators_are_never_called_and_group_e_receives_public_input(self) -> None:
        from traceveil.v2 import bench_eval_e, bench_runner

        original_build = bench_runner.build_split_corpus
        splits: list[str] = []

        def observed_build(split: str, **kwargs: object) -> tuple[object, ...]:
            splits.append(split)
            return original_build(split, **kwargs)

        original_runner = bench_eval_e.run_product_group_e
        runner_inputs: list[object] = []

        def observed_runner(value: object) -> object:
            runner_inputs.append(value)
            self.assertIsInstance(value, bench_eval_e.PublicCaseInput)
            self.assertFalse(hasattr(value, "sensitive_spans"))
            self.assertFalse(hasattr(value, "expected_answers"))
            return original_runner(value)

        with patch("traceveil.v2.bench_runner.build_split_corpus", side_effect=observed_build):
            preregister_dev_val_manifest()
            with patch("traceveil.v2.bench_runner.run_product_group_e", side_effect=observed_runner):
                report = run_v21_dev_val_experiment()
        self.assertTrue(report["all_gates_passed"])
        self.assertTrue(splits)
        self.assertNotIn("frozen", splits)
        self.assertEqual(len(runner_inputs), 80)

    def test_frozen_and_denominator_tampering(self) -> None:
        report = run_v21_dev_val_experiment()
        cases = (
            ("top_frozen", lambda value: value.__setitem__("frozen_accessed", True), "frozen_isolation_violated"),
            ("top_official", lambda value: value.__setitem__("official_frozen_evidence", True), "frozen_isolation_violated"),
            ("validation_count", lambda value: value["validation"]["corpus"].__setitem__("accessed_case_count", 19), "denominator_tampered"),
            ("empty_pairs", lambda value: value["dev"]["paired_cd"].__setitem__("items", []), "paired_cd_recompute_mismatch"),
        )
        for name, mutate, code in cases:
            with self.subTest(mutation=name):
                changed = copy.deepcopy(report)
                mutate(changed)
                self.assertIn(code, verify_v21_experiment_report(changed)["errors"])
        empty_pairs = copy.deepcopy(report)
        empty_pairs["dev"]["paired_cd"]["items"] = []
        self.assertIn("denominator_tampered", verify_v21_experiment_report(empty_pairs)["errors"])

    def test_paired_cd_digests_fault_counts_and_validation_labels(self) -> None:
        report = run_v21_dev_val_experiment()
        validation = report["validation"]["paired_cd"]
        residual = validation["by_label"]["fault_residual"]
        self.assertEqual(residual["total"], 4)
        self.assertEqual(residual["exit_1"], 4)
        self.assertEqual(residual["exit_2"], 0)
        self.assertEqual(residual["exit_0"], 0)
        item = report["dev"]["paired_cd"]["items"][0]
        self.assertEqual(item["byte_digest"], item["group_c_digest"])
        self.assertEqual(item["byte_digest"], item["group_d_digest"])
        self.assertTrue(item["digests_match"])
        changed = copy.deepcopy(report)
        del changed["dev"]["paired_cd"]["items"][0]["group_c_digest"]
        self.assertIn("cd_digest_mismatch", verify_v21_experiment_report(changed)["errors"])
        changed = copy.deepcopy(report)
        changed["validation"]["paired_cd"]["items"][1]["group_d_exit"] = 0
        self.assertIn("paired_cd_recompute_mismatch", verify_v21_experiment_report(changed)["errors"])

    def test_paired_cd_candidate_mutation_matrix(self) -> None:
        baseline = run_v21_dev_val_experiment()
        mutations = (
            ("clean_deletion", lambda value: value["dev"]["paired_cd"]["items"].pop(0)),
            ("fault_deletion", lambda value: value["dev"]["paired_cd"]["items"].pop(1)),
            (
                "cross_case_replacement",
                lambda value: (
                    value["dev"]["paired_cd"]["items"][1].__setitem__("case_id", "dev_req_retry_001"),
                    value["dev"]["paired_cd"]["items"][1].__setitem__("candidate_id", "dev_req_retry_001:fault_residual"),
                ),
            ),
            ("candidate_id_mismatch", lambda value: value["dev"]["paired_cd"]["items"][1].__setitem__("candidate_id", "forged:fault_residual")),
            ("unknown_fault_label", lambda value: value["dev"]["paired_cd"]["items"][1].__setitem__("label", "fault_unknown")),
            ("by_label_bucket", lambda value: value["dev"]["paired_cd"]["by_label"]["clean"].__setitem__("exit_0", 999)),
            ("missing_fault_classification", lambda value: value["dev"]["paired_cd"].pop("fault_classification")),
        )
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                changed = copy.deepcopy(baseline)
                mutate(changed)
                self.assertIn("paired_cd_recompute_mismatch", verify_v21_experiment_report(changed)["errors"])

    def test_preregistration_case_list_is_cross_checked(self) -> None:
        report = run_v21_dev_val_experiment()
        changed = copy.deepcopy(report)
        changed["preregistration"]["splits"]["validation"]["cases"].pop()
        result = verify_v21_experiment_report(changed)
        self.assertIn("preregistration_mismatch", result["errors"])
        self.assertIn("denominator_tampered", result["errors"])

    def test_malformed_group_e_rows_and_artifacts_are_rejected_without_exceptions(self) -> None:
        baseline = run_v21_dev_val_experiment(challenge_cases=load_cases_for_test())
        for split, reason in (
            ("dev", "group_e_recompute_mismatch"),
            ("challenge_families", "challenge_recompute_mismatch"),
        ):
            with self.subTest(split=split):
                changed = copy.deepcopy(baseline)
                group = changed[split]["group_e"]
                group["case_results"][0] = None
                group["items"][0] = None
                checked = verify_v21_experiment_report(changed)
                self.assertFalse(checked["valid"])
                self.assertIn(reason, checked["errors"])

        changed = copy.deepcopy(baseline)
        artifact = changed["dev"]["group_e"]["candidate_artifacts"][0]
        artifact["candidate_byte_length"] = float(artifact["candidate_byte_length"])
        self.assertIn("candidate_artifact_unbound", verify_v21_experiment_report(changed)["errors"])

    def test_experiment_version_requires_an_integer(self) -> None:
        report = run_v21_dev_val_experiment()
        report["version"] = True
        checked = verify_v21_experiment_report(report)
        self.assertFalse(checked["valid"])
        self.assertIn("format_mismatch", checked["errors"])

    def test_group_e_count_rate_bucket_and_span_tampering(self) -> None:
        report = run_v21_dev_val_experiment()
        mutations = (
            ("overall_counts", lambda value: value["dev"]["group_e"]["overall"].__setitem__("case_count", 59)),
            ("overall_rates", lambda value: value["dev"]["group_e"]["overall"].__setitem__("precision", 0.5)),
            ("family_bucket", lambda value: value["dev"]["group_e"]["by_family"].pop("dev_req_interleaved")),
            ("category_bucket", lambda value: value["dev"]["group_e"]["by_category"].pop("request")),
            ("legacy_span", lambda value: value["dev"]["group_e"]["legacy_span_overall"].__setitem__("tp", 1)),
            ("legacy_span_category", lambda value: value["dev"]["group_e"]["legacy_span_by_category"]["request_id"].__setitem__("tp", 1)),
            ("span_category", lambda value: value["dev"]["group_e"]["span_by_category"]["request_id"].__setitem__("tp", 999)),
            ("span_family_category", lambda value: value["dev"]["group_e"]["span_by_family_category"]["dev_req_interleaved"]["request_id"].__setitem__("tp", 999)),
            ("family_residual_rate", lambda value: value["dev"]["group_e"]["by_family"]["dev_req_interleaved"].__setitem__("any_residual_rate", 0.5)),
        )
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                changed = copy.deepcopy(report)
                mutate(changed)
                self.assertIn("group_e_recompute_mismatch", verify_v21_experiment_report(changed)["errors"])

    def test_group_e_overall_rate_tamper_matrix(self) -> None:
        baseline = run_v21_dev_val_experiment()
        for field in ("any_residual_rate", "query_exact_match_rate", "precision", "recall", "false_redaction_rate"):
            with self.subTest(field=field):
                changed = copy.deepcopy(baseline)
                changed["dev"]["group_e"]["overall"][field] = 0.125
                self.assertIn("group_e_recompute_mismatch", verify_v21_experiment_report(changed)["errors"])

    def test_challenge_loader_and_same_family_multiple_cases(self) -> None:
        cases = _challenge_cases()
        self.assertGreaterEqual(len({case["family_id"] for case in cases}), 2)
        self.assertTrue(all(sum(row["family_id"] == family for row in cases) >= 2 for family in {row["family_id"] for row in cases}))
        self.assertTrue(all(row["sensitive_spans"] for row in cases))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "challenge.json"
            mixed_spans = copy.deepcopy(cases)
            span = mixed_spans[0]["sensitive_spans"][0]
            mixed_spans[0]["sensitive_spans"][0] = [span["source"], span["start"], span["end"], span["category"]]
            _write_json(path, _challenge_document(tuple(mixed_spans)))
            previous = Path.cwd()
            try:
                os.chdir(directory)
                loaded = load_challenge_cases_file("challenge.json")
            finally:
                os.chdir(previous)
        self.assertEqual(len(loaded), 4)
        self.assertEqual(loaded[0].family_id, loaded[1].family_id)
        result = run_challenge_families(loaded)
        self.assertEqual(result["family_count"], 2)
        self.assertEqual(result["case_count"], 4)
        self.assertEqual(result["status"], "evaluated")
        self.assertEqual(result["group_e"]["overall"]["case_count"], 4)
        self.assertEqual(set(result["groups_abc"]), {"A", "B", "C"})
        self.assertEqual(result["groups_abc"]["A"]["denominator"], 4)
        self.assertTrue(result["limitations"])

    def test_challenge_loader_rejects_invalid_inputs(self) -> None:
        valid_cases = _challenge_cases()
        mutations = (
            ("frozen_split", lambda rows: rows[0].__setitem__("split", "frozen")),
            ("not_synthetic", lambda rows: rows[0].__setitem__("synthetic", False)),
            ("out_of_bounds_span", lambda rows: rows[0]["sensitive_spans"][0].__setitem__("end", len(rows[0]["sources"][0]) + 1)),
            ("boolean_span_offset", lambda rows: rows[0]["sensitive_spans"][0].__setitem__("start", True)),
            ("empty_span", lambda rows: rows[0]["sensitive_spans"][0].__setitem__("end", rows[0]["sensitive_spans"][0]["start"])),
            ("built_in_family", lambda rows: rows[0].__setitem__("family_id", "dev_req_interleaved")),
            ("duplicate_case_id", lambda rows: rows[1].__setitem__("case_id", rows[0]["case_id"])),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "challenge.json"
            for name, mutate in mutations:
                with self.subTest(mutation=name):
                    rows = copy.deepcopy(valid_cases)
                    mutate(rows)
                    _write_json(path, _challenge_document(tuple(rows)))
                    with self.assertRaises(BenchSpecError):
                        load_challenge_cases_file(str(path))
            path.write_text('{"format":"traceveil-v21-challenge-suite-v1","format":"bad","suite_role":"internal_challenge_unseen","cases":[]}', encoding="utf-8")
            with self.assertRaisesRegex(BenchSpecError, "duplicate_json_key"):
                load_challenge_cases_file(str(path))
            path.write_text('{"format":"traceveil-v21-challenge-suite-v1","suite_role":"internal_challenge_unseen","cases":[NaN]}', encoding="utf-8")
            with self.assertRaisesRegex(BenchSpecError, "nonfinite_json"):
                load_challenge_cases_file(str(path))
            _write_json(path, _challenge_document(()))
            with self.assertRaisesRegex(BenchSpecError, "invalid_challenge_cases"):
                load_challenge_cases_file(str(path))

    def test_challenge_loader_rejects_directory_symlink_and_oversized_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaises(BenchSpecError):
                load_challenge_cases_file(str(root))
            oversized = root / "oversized.json"
            with oversized.open("wb") as stream:
                stream.truncate(8 * 1024 * 1024 + 1)
            with self.assertRaisesRegex(BenchSpecError, "challenge_file_too_large"):
                load_challenge_cases_file(str(oversized))
            target = root / "target.json"
            _write_json(target, _challenge_document())
            link = root / "challenge-link.json"
            try:
                os.symlink(target, link)
            except (OSError, NotImplementedError):
                self.skipTest("this Windows environment does not permit creating symlinks")
            with self.assertRaises(BenchSpecError):
                load_challenge_cases_file(str(link))

    def test_valid_synthetic_challenge_report_and_deep_tamper_checks(self) -> None:
        from traceveil.v2.bench_runner import _not_provided_challenge_report

        report = run_v21_dev_val_experiment(challenge_cases=load_cases_for_test())
        challenge = report["challenge_families"]
        self.assertTrue(verify_v21_experiment_report(report)["valid"])
        self.assertEqual(challenge["status"], "evaluated")
        self.assertEqual(challenge["family_count"], 2)
        self.assertEqual(challenge["case_count"], 4)
        self.assertEqual(challenge["families"], challenge["group_e"]["by_family"])
        self.assertNotIn("/home/demo_user", json.dumps(report))
        self.assertTrue(verify_v21_experiment_report({**report, "challenge_families": _not_provided_challenge_report()})["valid"])

        family = next(iter(challenge["group_e"]["by_family"]))
        category = next(iter(challenge["group_e"]["by_category"]))
        mutations = (
            ("overall_case_count", lambda value: value["challenge_families"]["group_e"]["overall"].__setitem__("case_count", 9)),
            ("overall_rate", lambda value: value["challenge_families"]["group_e"]["overall"].__setitem__("precision", 0.25)),
            ("family_count", lambda value: value["challenge_families"]["group_e"]["by_family"][family].__setitem__("case_count", 9)),
            ("category_rate", lambda value: value["challenge_families"]["group_e"]["by_category"][category].__setitem__("supported_completion_rate", 0.25)),
            ("missing_overall_field", lambda value: value["challenge_families"]["group_e"]["overall"].pop("precision")),
            ("boolean_count", lambda value: value["challenge_families"]["group_e"]["overall"].__setitem__("case_count", True)),
            ("case_result", lambda value: value["challenge_families"]["group_e"]["case_results"][0].__setitem__("family_id", "tampered")),
            ("remove_failures", lambda value: value["challenge_families"].pop("failures")),
            ("remove_items", lambda value: value["challenge_families"]["group_e"].pop("items")),
            ("remove_roster", lambda value: value["challenge_families"].pop("roster")),
            ("change_digest", lambda value: value["challenge_families"].__setitem__("content_digest", "0" * 64)),
            ("change_abc", lambda value: value["challenge_families"]["groups_abc"]["A"].__setitem__("mismatch_count", 999)),
        )
        for name, mutate in mutations:
            with self.subTest(challenge_mutation=name):
                changed = copy.deepcopy(report)
                mutate(changed)
                self.assertIn("challenge_recompute_mismatch", verify_v21_experiment_report(changed)["errors"])

    def test_challenge_roster_rejects_builtin_collision_and_duplicate_family_is_valid(self) -> None:
        cases = load_cases_for_test()
        self.assertTrue(verify_v21_experiment_report(run_v21_dev_val_experiment(challenge_cases=cases))["valid"])
        built_in = build_split_corpus("dev")[0]
        with self.assertRaises(BenchSpecError):
            run_challenge_families((built_in,))
        report = run_v21_dev_val_experiment(challenge_cases=cases)
        changed = copy.deepcopy(report)
        changed["challenge_families"]["roster"][0]["case_id"] = built_in.case_id
        changed["challenge_families"]["roster"][0]["family_id"] = built_in.family_id
        self.assertIn("challenge_recompute_mismatch", verify_v21_experiment_report(changed)["errors"])

    def test_cli_runs_from_empty_cwd_with_restricted_environment(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cwd = Path(directory)
            preregister = _invoke_cli(["--preregister"], cwd)
            self.assertEqual(preregister.returncode, 0, preregister.stderr)
            preregistration = json.loads(preregister.stdout)
            prereg_path = cwd / "preregistration.json"
            _write_json(prereg_path, preregistration)

            run = _invoke_cli(["--run"], cwd)
            self.assertEqual(run.returncode, 0, run.stderr)
            report = json.loads(run.stdout)
            self.assertTrue(report["all_gates_passed"])
            report_path = cwd / "report.json"
            _write_json(report_path, report)
            verified = _invoke_cli(["--verify-report", str(report_path), "--preregistration", str(prereg_path)], cwd)
            self.assertEqual(verified.returncode, 0, verified.stderr)
            self.assertTrue(json.loads(verified.stdout)["valid"])

            challenge_path = cwd / "challenge.json"
            _write_json(challenge_path, _challenge_document())
            challenge_run = _invoke_cli(["--run", "--challenge-file", str(challenge_path)], cwd)
            self.assertEqual(challenge_run.returncode, 0, challenge_run.stderr)
            challenge_report = json.loads(challenge_run.stdout)
            self.assertEqual(challenge_report["challenge_families"]["status"], "evaluated")
            self.assertEqual(challenge_report["challenge_families"]["case_count"], 4)

            output_path = cwd / "exclusive-output.json"
            first_output = _invoke_cli(["--preregister", "--out", str(output_path)], cwd)
            self.assertEqual(first_output.returncode, 0, first_output.stderr)
            original_bytes = output_path.read_bytes()
            self.assertEqual(first_output.stdout.encode("utf-8"), original_bytes)
            second_output = _invoke_cli(["--preregister", "--out", str(output_path)], cwd)
            self.assertEqual(second_output.returncode, 2)
            self.assertEqual(json.loads(second_output.stderr)["error"]["code"], "output_exists")
            self.assertEqual(output_path.read_bytes(), original_bytes)

            missing_marker = "PRIVATE_SECRET_FILE_8C8D.json"
            missing = _invoke_cli(["--verify-report", str(cwd / missing_marker)], cwd)
            self.assertEqual(missing.returncode, 2)
            self.assertNotIn(missing_marker, missing.stdout + missing.stderr)
            self.assertNotIn(str(cwd), missing.stdout + missing.stderr)

            conflict = _invoke_cli(["--run", "--verify-report", "conflict.json"], cwd)
            self.assertEqual(conflict.returncode, 2)
            self.assertEqual(json.loads(conflict.stderr)["error"]["code"], "invalid_arguments")
            abbreviated = _invoke_cli(["--ver", str(report_path)], cwd)
            self.assertEqual(abbreviated.returncode, 2)
            self.assertEqual(json.loads(abbreviated.stderr)["error"]["code"], "invalid_arguments")

            duplicate = cwd / "duplicate.json"
            duplicate.write_text('{"format":"a","format":"b"}', encoding="utf-8")
            duplicate_result = _invoke_cli(["--verify-report", str(duplicate)], cwd)
            self.assertEqual(duplicate_result.returncode, 2)
            self.assertEqual(json.loads(duplicate_result.stderr)["error"]["code"], "duplicate_json_key")

            nonfinite = cwd / "nonfinite.json"
            nonfinite.write_text('{"value":NaN}', encoding="utf-8")
            nonfinite_result = _invoke_cli(["--verify-report", str(nonfinite)], cwd)
            self.assertEqual(nonfinite_result.returncode, 2)
            self.assertEqual(json.loads(nonfinite_result.stderr)["error"]["code"], "invalid_json")

            oversized = cwd / "oversized-report.json"
            with oversized.open("wb") as stream:
                stream.truncate(16 * 1024 * 1024 + 1)
            oversized_result = _invoke_cli(["--verify-report", str(oversized)], cwd)
            self.assertEqual(oversized_result.returncode, 2)
            self.assertEqual(json.loads(oversized_result.stderr)["error"]["code"], "input_too_large")

    def test_cli_and_loader_reject_symlink_paths(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.json"
            _write_json(target, preregister_dev_val_manifest())
            link = root / "linked.json"
            try:
                os.symlink(target, link)
            except (OSError, NotImplementedError):
                self.skipTest("this Windows environment does not permit creating symlinks")
            result = _invoke_cli(["--verify-report", str(link)], root)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stderr)["error"]["code"], "unsafe_path")
            output_link = root / "linked-output.json"
            os.symlink(target, output_link)
            out_result = _invoke_cli(["--preregister", "--out", str(output_link)], root)
            self.assertEqual(out_result.returncode, 2)
            self.assertEqual(json.loads(out_result.stderr)["error"]["code"], "unsafe_path")


def load_cases_for_test() -> tuple[object, ...]:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "challenge.json"
        _write_json(path, _challenge_document())
        return load_challenge_cases_file(str(path))


if __name__ == "__main__":
    unittest.main()
