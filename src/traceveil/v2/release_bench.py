"""Explicit release-manifest gated benchmark entry for frozen candidates (V2-08-01).

Design invariants:
- ``cli bench --suite release`` strictly requires an explicit release manifest
  binding ``candidate_version``, ``policy_id``, ``suite_fingerprint`` (SHA-256
  of the frozen suite file), ``environment``, and explicit ``owner_approved``.
- Rejects missing manifests, unapproved manifests, tampered suite fingerprints,
  and duplicate ``candidate_version`` runs (never overwriting historical
  release records).
- Ordinary dev/validation runs and tests never open official frozen files;
  tests validate this gate exclusively against small independent temporary mock
  suites.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any

from .bench_eval_e import evaluate_group_e, run_product_group_e
from .bench_spec import (
    BENCH_MANIFEST_VERSION,
    BenchSpecError,
    GroundTruthCase,
    GroundTruthSpan,
)
from .safe_io import write_exclusive_bytes


@dataclass(frozen=True, slots=True)
class ReleaseManifest:
    """Explicitly signed/approved release candidate manifest."""

    candidate_version: str
    policy_id: str
    suite_path: str
    suite_fingerprint: str
    environment: str
    owner_approved: bool
    is_mock_suite: bool = False


def compute_file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_release_manifest(manifest_path: Path) -> ReleaseManifest:
    if not manifest_path.is_file():
        raise BenchSpecError("release_manifest_missing")
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise BenchSpecError("invalid_release_manifest") from None
    if type(raw) is not dict:
        raise BenchSpecError("invalid_release_manifest")
    required = {
        "candidate_version",
        "policy_id",
        "suite_path",
        "suite_fingerprint",
        "environment",
        "owner_approved",
    }
    if required - set(raw):
        raise BenchSpecError("incomplete_release_manifest")
    if raw["owner_approved"] is not True:
        raise BenchSpecError("owner_approval_required")
    for key in ("candidate_version", "policy_id", "suite_path", "suite_fingerprint", "environment"):
        if type(raw[key]) is not str or not raw[key].strip():
            raise BenchSpecError("invalid_release_manifest")
    return ReleaseManifest(
        candidate_version=raw["candidate_version"].strip(),
        policy_id=raw["policy_id"].strip(),
        suite_path=raw["suite_path"].strip(),
        suite_fingerprint=raw["suite_fingerprint"].strip().lower(),
        environment=raw["environment"].strip(),
        owner_approved=True,
        is_mock_suite=bool(raw.get("is_mock_suite", False)),
    )


def _load_frozen_suite_cases(suite_path: Path) -> tuple[GroundTruthCase, ...]:
    try:
        raw = json.loads(suite_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise BenchSpecError("invalid_frozen_suite") from None
    if type(raw) is not dict or type(raw.get("cases")) is not list or not raw["cases"]:
        raise BenchSpecError("invalid_frozen_suite")
    cases: list[GroundTruthCase] = []
    for item in raw["cases"]:
        spans = tuple(
            GroundTruthSpan(sp["source"], sp["start"], sp["end"], sp["category"])
            for sp in item.get("sensitive_spans", ())
        )
        cases.append(
            GroundTruthCase(
                case_id=item["case_id"],
                family_id=item["family_id"],
                split="frozen",
                category=item["category"],
                version=item.get("version", BENCH_MANIFEST_VERSION),
                seed=item.get("seed", 1),
                sources=tuple(item["sources"]),
                sensitive_spans=spans,
                preserved_fields=tuple(item.get("preserved_fields", ())),
                applicable_queries=tuple(item.get("applicable_queries", ())),
                expected_answers=tuple(tuple(a) for a in item.get("expected_answers", ())),
                expected_exit_code=item["expected_exit_code"],
                synthetic=bool(item.get("synthetic", True)),
            )
        )
    return tuple(cases)


def run_release_benchmark(
    manifest_path: Path | None,
    *,
    history_dir: Path | None = None,
) -> dict[str, Any]:
    """Validate release manifest, check tamper-proof fingerprint, run once, and record non-overwriting history."""
    if manifest_path is None:
        raise BenchSpecError("release_suite_locked")
    manifest = load_release_manifest(Path(manifest_path))

    suite_file = Path(manifest.suite_path)
    if not suite_file.is_absolute():
        suite_file = (Path(manifest_path).parent / suite_file).resolve()
    if not suite_file.is_file():
        raise BenchSpecError("frozen_suite_missing")

    actual_fp = compute_file_sha256(suite_file).lower()
    if actual_fp != manifest.suite_fingerprint:
        raise BenchSpecError("suite_fingerprint_mismatch")

    history_file: Path | None = None
    if history_dir is not None:
        hdir = Path(history_dir)
        hdir.mkdir(parents=True, exist_ok=True)
        safe_ver = "".join(c if (c.isalnum() or c in "._-") else "_" for c in manifest.candidate_version)
        history_file = hdir / f"release-{safe_ver}.json"
        if history_file.exists():
            raise BenchSpecError("release_version_already_recorded")

    cases = _load_frozen_suite_cases(suite_file)
    eval_report = evaluate_group_e(cases, runner=run_product_group_e, allow_frozen=True)

    result: dict[str, Any] = {
        "format": "traceveil-v2-release-bench-v1",
        "version": 1,
        "candidate_version": manifest.candidate_version,
        "policy_id": manifest.policy_id,
        "suite_fingerprint": actual_fp,
        "environment": manifest.environment,
        "owner_approved": True,
        "is_mock_suite": manifest.is_mock_suite,
        "case_count": len(cases),
        "group_e": eval_report.to_public_dict(),
    }

    if history_file is not None:
        payload = (json.dumps(result, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
        try:
            write_exclusive_bytes(history_file, payload)
        except Exception:
            raise BenchSpecError("release_version_already_recorded") from None

    return result
