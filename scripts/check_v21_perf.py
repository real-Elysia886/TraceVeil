"""Run or independently verify the locked V2.1 performance protocol."""

from __future__ import annotations

import argparse
import json
import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from traceveil.v2.candidate_parser import parse_external_candidate
from traceveil.v2.contracts import EnvelopeFormat, InputKind
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.perf_bench import (
    HISTORICAL_BASELINE_NOTE,
    LOCKED_SAMPLE_504_MATCH_COUNT,
    LOCKED_SAMPLE_BYTES,
    LOCKED_SAMPLE_COMBINED_SHA256,
    _canonical_json_bytes,
    _perf_source_tree_sha256,
    build_1mib_representative_sample,
    compare_outputs_modulo_aliases,
    run_locked_perf_protocol,
    verify_perf_protocol_report,
)
from traceveil.v2.service import audit_candidate, prepare_candidate
from traceveil.v2.verify_request import verify_request_correlation
from traceveil.v2.provenance_sig import read_trusted_public_key


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


def _reject_nonfinite(token: str) -> Any:
    raise ValueError("nonfinite_json_number")


def _semantic_validation() -> dict[str, Any]:
    gateway, app = build_1mib_representative_sample(target_bytes=LOCKED_SAMPLE_BYTES)
    source_bytes = gateway + app
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(PROJECT_ROOT / "src")
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["PYTHONIOENCODING"] = "utf-8"
    with tempfile.TemporaryDirectory(prefix="traceveil-perf-semantic-") as directory:
        root = Path(directory)
        gateway_path = root / "gateway.jsonl"
        app_path = root / "app.jsonl"
        first_path = root / "candidate-a.jsonl"
        second_path = root / "candidate-b.jsonl"
        gateway_path.write_bytes(gateway)
        app_path.write_bytes(app)
        source_args = ["--source", str(gateway_path), "--source", str(app_path), "--kind", "request-jsonl"]

        def invoke(arguments: list[str]) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, "-m", "traceveil", *arguments],
                cwd=PROJECT_ROOT,
                env=environment,
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
                timeout=120,
            )

        first = invoke(["prepare", *source_args, "--format", "jsonl", "--out", str(first_path)])
        second = invoke(["prepare", *source_args, "--format", "jsonl", "--out", str(second_path)])
        first_bytes = first_path.read_bytes() if first_path.is_file() else None
        second_bytes = second_path.read_bytes() if second_path.is_file() else None
        audited = invoke(["audit", *source_args, "--candidate", str(first_path), "--profile", "request"])
        first_report = json.loads(first.stdout) if first.stdout else {}
        second_report = json.loads(second.stdout) if second.stdout else {}
        audit_report = json.loads(audited.stdout) if audited.stdout else {}
        comparison = compare_outputs_modulo_aliases(first_report, first_bytes, second_report, second_bytes)
        sources = read_sources([
            paste_input(gateway.decode("utf-8"), declared_kind=InputKind.REQUEST_JSONL),
            paste_input(app.decode("utf-8"), declared_kind=InputKind.REQUEST_JSONL),
        ])
        audited_candidate = parse_external_candidate(first_bytes or b"")
        correlation = verify_request_correlation(sources, audited_candidate)
        match_count = correlation.original_match_count
        privacy = audit_report.get("sections", {}).get("privacy", {})
        residual_reason = privacy.get("reason_codes", [None])[0] if privacy.get("reason_codes") else None
        candidate_digest = hashlib.sha256(first_bytes).hexdigest() if first_bytes is not None else ""
        second_digest = hashlib.sha256(second_bytes).hexdigest() if second_bytes is not None else ""
        audit_digest = hashlib.sha256(audited.stdout.encode("utf-8")).hexdigest()
        audit_exit_code = audited.returncode
        prepare_exit_code = first.returncode

    passed = (
        prepare_exit_code == 0
        and second.returncode == 0
        and audit_exit_code == 0
        and match_count == LOCKED_SAMPLE_504_MATCH_COUNT
        and residual_reason == "zero_residuals"
        and comparison.get("equivalent") is True
        and audit_report.get("issue_count") == 0
    )
    return {
        "passed": passed,
        "prepare_exit_code": prepare_exit_code,
        "audit_exit_code": audit_exit_code,
        "original_match_count": match_count,
        "residual_reason": residual_reason,
        "equivalent": comparison.get("equivalent") is True,
        "equivalence_reason_code": comparison.get("reason_code", "invalid_report"),
        "source_bytes_sha256": hashlib.sha256(source_bytes).hexdigest(),
        "candidate_output_sha256": candidate_digest,
        "second_candidate_output_sha256": second_digest,
        "audit_report_sha256": audit_digest,
    }


def _write_report_without_overwrite(path: Path, report: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write("\n")


def _load_report(path: Path) -> dict[str, Any]:
    data = json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=_reject_duplicate_pairs,
        parse_constant=_reject_nonfinite,
    )
    if type(data) is not dict:
        raise ValueError("invalid_protocol_report")
    return data


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--run-formal", action="store_true")
    group.add_argument("--check", type=Path, metavar="REPORT_JSON")
    parser.add_argument("--out", type=Path, metavar="REPORT_JSON")
    parser.add_argument("--runs", type=int, default=30)
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--trusted-public-key", type=Path, metavar="PUBLIC_KEY_FILE")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.run_formal:
        if args.out is None:
            print(json.dumps({"valid": False, "blocking_reasons": ["out_path_required"]}))
            return 2
        if args.runs < 1 or args.timeout < 1:
            print(json.dumps({"valid": False, "blocking_reasons": ["invalid_run_configuration"]}))
            return 2
        try:
            report = run_locked_perf_protocol(runs=args.runs, timeout=args.timeout, project_src=PROJECT_ROOT / "src")
            report["semantic_validation"] = _semantic_validation()
            report["synthetic_only"] = False
            report["blocking_reasons"] = [
                reason for reason in report.get("blocking_reasons", [])
                if reason != "execution_source_unproven"
            ]
            if not report["semantic_validation"]["passed"]:
                report["meets_formal_target"] = False
                report["blocking_reasons"] = list(dict.fromkeys((*report["blocking_reasons"], "semantic_validation_failed")))
            else:
                report["meets_formal_target"] = not report["blocking_reasons"]
            payload = dict(report)
            report_path = args.out.resolve()
            proof = {
                "format": "traceveil-v2-perf-execution-source-v1",
                "report_path": str(report_path),
                "report_payload_sha256": hashlib.sha256(_canonical_json_bytes(payload)).hexdigest(),
                "source_tree_sha256": _perf_source_tree_sha256(),
                "sample_sha256": report.get("sample_sha256"),
                "candidate_output_sha256": report["semantic_validation"].get("candidate_output_sha256"),
                "audit_report_sha256": report["semantic_validation"].get("audit_report_sha256"),
                "prepare_exit_code": report["semantic_validation"].get("prepare_exit_code"),
                "audit_exit_code": report["semantic_validation"].get("audit_exit_code"),
                "execution_source": "traceveil.cli.prepare-audit-subprocess",
                "execution_synthetic": False,
                "run_execution_proof_sha256": hashlib.sha256(
                    _canonical_json_bytes(report.get("run_execution_proof", []))
                ).hexdigest(),
            }
            report["execution_source_proof"] = proof
            _write_report_without_overwrite(args.out, report)
            checked = verify_perf_protocol_report(report)
        except FileExistsError:
            print(json.dumps({"valid": False, "blocking_reasons": ["output_already_exists"]}))
            return 2
        except (OSError, UnicodeError, ValueError, subprocess.SubprocessError):
            print(json.dumps({"valid": False, "blocking_reasons": ["formal_run_failed"]}))
            return 2
        summary = {
            "valid": checked["valid"],
            "meets_formal_target": checked["meets_formal_target"],
            "blocking_reasons": checked["blocking_reasons"],
            "sample_bytes": report.get("sample_bytes"),
            "sample_sha256": report.get("sample_sha256"),
            "attempted_runs": report.get("attempted_runs"),
            "valid_runs": report.get("valid_runs"),
            "p95_total_ms": report.get("p95_total_ms"),
            "max_peak_memory_mib": report.get("max_peak_memory_mib"),
            "output": str(args.out),
            "historical_baseline_note": HISTORICAL_BASELINE_NOTE,
        }
        print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
        return 0 if summary["valid"] and summary["meets_formal_target"] else 1

    try:
        report = _load_report(args.check)
    except (OSError, UnicodeError, ValueError):
        print(json.dumps({"valid": False, "meets_formal_target": False, "blocking_reasons": ["invalid_protocol_report"]}))
        return 1
    trusted_keys = None
    if args.trusted_public_key is not None:
        try:
            trusted_keys = read_trusted_public_key(str(args.trusted_public_key))
        except ValueError as exc:
            print(json.dumps({"valid": False, "meets_formal_target": False, "blocking_reasons": [str(exc)]}))
            return 1
    checked = verify_perf_protocol_report(report, trusted_public_keys=trusted_keys)
    recomputed = checked["recomputed"]
    summary = {
        "valid": checked["valid"],
        "meets_formal_target": checked["meets_formal_target"],
        "blocking_reasons": checked["blocking_reasons"],
        "signature_status": checked.get("signature_status"),
        "signature_key_id": checked.get("signature_key_id"),
        "sample_bytes": report.get("sample_bytes"),
        "sample_sha256": report.get("sample_sha256"),
        "attempted_runs": recomputed.get("attempted_runs") if recomputed else None,
        "valid_runs": recomputed.get("valid_runs") if recomputed else None,
        "failed_runs": recomputed.get("failed_runs") if recomputed else None,
        "p95_total_ms": recomputed.get("p95_total_ms") if recomputed else None,
        "max_peak_memory_mib": recomputed.get("max_peak_memory_mib") if recomputed else None,
    }
    print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
    return 0 if summary["valid"] and summary["meets_formal_target"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
