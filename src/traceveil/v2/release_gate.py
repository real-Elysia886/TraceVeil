"""Local release gate and failure/gap checklist.

The gate is deliberately conservative. Evidence is evaluated as a collection
of records per pillar, so a later passing record can never hide an earlier
failure for the same candidate. Cross-version evidence is reported separately
and cannot satisfy current-candidate requirements.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import math
import re
from typing import Any, Mapping, Sequence

REQUIRED_PILLARS: tuple[str, ...] = (
    "privacy_regression",
    "coverage_and_query",
    "official_frozen_bench",
    "performance",
    "package_check",
    "platform_matrix",
)


@dataclass(frozen=True, slots=True)
class GateEvidence:
    """One version-bound evidence record submitted to the local release gate."""

    pillar: str
    version: str
    source: str
    measured: bool
    passed: bool
    metrics: Mapping[str, Any] = field(default_factory=dict)
    candidate_digest: str | None = None
    history_path: str | None = None
    history_sha256: str | None = None

    def to_public_dict(self) -> dict[str, Any]:
        public_metrics: Any
        if isinstance(self.metrics, Mapping):
            public_metrics = dict(self.metrics)
        else:
            public_metrics = self.metrics
        result = {
            "pillar": self.pillar,
            "version": self.version,
            "source": self.source,
            "measured": self.measured,
            "passed": self.passed,
            "metrics": public_metrics,
        }
        if self.candidate_digest is not None:
            result["candidate_digest"] = self.candidate_digest
        if self.history_path is not None:
            result["history_path"] = self.history_path
        if self.history_sha256 is not None:
            result["history_sha256"] = self.history_sha256
        return result


def _add_once(values: list[str], value: str) -> None:
    if value not in values:
        values.append(value)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _validate_metrics(
    item: GateEvidence,
    *,
    blockers: list[str],
    gaps: list[str],
    trusted_public_keys: Mapping[str, bytes | str] | None = None,
) -> bool:
    """Validate measured evidence without silently coercing malformed values."""

    if not isinstance(item.source, str) or not item.source.strip():
        _add_once(blockers, f"invalid_source:{item.pillar}")
        return False

    metrics = item.metrics
    if not isinstance(metrics, Mapping):
        _add_once(blockers, f"invalid_metrics:{item.pillar}")
        return False

    required: dict[str, tuple[str, ...]] = {
        "privacy_regression": ("leaked_cases", "leaked_checkpoints", "completable_passed"),
        "coverage_and_query": ("supported_completion_rate", "any_residual_rate", "false_passes"),
        "official_frozen_bench": ("is_mock_suite", "leaked_cases", "false_passes"),
        "performance": ("valid_runs", "meets_time_budget", "meets_memory_budget"),
        "package_check": ("clean_install",),
        "platform_matrix": ("verified_platforms",),
    }
    names = required.get(item.pillar, ())
    valid = True
    for name in names:
        if name not in metrics:
            _add_once(blockers, f"missing_metric:{item.pillar}:{name}")
            valid = False

    count_names = {
        "leaked_cases",
        "leaked_checkpoints",
        "completable_passed",
        "false_passes",
        "valid_runs",
        "denominator",
        "total_cases",
        "total",
    }
    ratio_names = {"supported_completion_rate", "any_residual_rate"}
    for name, value in metrics.items():
        if name in count_names:
            if not isinstance(value, int) or isinstance(value, bool):
                _add_once(blockers, f"invalid_metric:{item.pillar}:{name}")
                valid = False
            elif value < 0:
                _add_once(blockers, f"negative_metric:{item.pillar}:{name}")
                valid = False
            elif name in {"denominator", "total_cases", "total"} and value == 0:
                _add_once(blockers, f"zero_denominator:{item.pillar}:{name}")
                valid = False
        elif name in ratio_names:
            if not _is_number(value) or isinstance(value, float) and not math.isfinite(value):
                _add_once(blockers, f"invalid_metric:{item.pillar}:{name}")
                valid = False
            elif value < 0 or value > 1:
                _add_once(blockers, f"negative_metric:{item.pillar}:{name}")
                valid = False

    # Boolean flags must remain booleans when supplied. Strings such as
    # ``"true"`` are not accepted as evidence of a measured result.
    for name in (
        "is_mock_suite",
        "official_frozen_evidence",
        "meets_time_budget",
        "meets_memory_budget",
        "clean_install",
    ):
        if name in metrics and not isinstance(metrics[name], bool):
            _add_once(blockers, f"invalid_metric:{item.pillar}:{name}")
            valid = False

    for name in ("evidence_tier", "run_status"):
        if name in metrics and (type(metrics[name]) is not str or not metrics[name].strip()):
            _add_once(blockers, f"invalid_metric:{item.pillar}:{name}")
            valid = False

    if "verified_platforms" in metrics:
        platforms = metrics["verified_platforms"]
        if isinstance(platforms, (str, bytes)) or not isinstance(platforms, Sequence):
            _add_once(blockers, f"invalid_metric:{item.pillar}:verified_platforms")
            valid = False
        elif any(not isinstance(platform, str) or not platform.strip() for platform in platforms):
            _add_once(blockers, f"invalid_metric:{item.pillar}:verified_platforms")
            valid = False

    if item.pillar == "performance" and "protocol_report" in metrics:
        protocol_report = metrics["protocol_report"]
        if not isinstance(protocol_report, Mapping):
            _add_once(blockers, "invalid_metric:performance:protocol_report")
            valid = False
        else:
            from .perf_bench import verify_perf_protocol_report

            verification = verify_perf_protocol_report(
                protocol_report, trusted_public_keys=trusted_public_keys
            )
            recomputed = verification.get("recomputed")
            if not verification.get("valid") or not isinstance(recomputed, Mapping):
                reasons = set(verification.get("blocking_reasons", ()))
                pending_reasons = {
                    "execution_source_unproven",
                    "external_signature_missing",
                    "external_signature_invalid",
                    "external_signature_untrusted_key",
                }
                if reasons - pending_reasons:
                    _add_once(blockers, "performance_protocol_invalid")
                    for reason in sorted(reasons - pending_reasons):
                        if isinstance(reason, str):
                            _add_once(blockers, f"performance_protocol:{reason}")
                    valid = False
                if "execution_source_unproven" in reasons:
                    _add_once(gaps, "performance_execution_source_unproven")
                signature_status = verification.get("signature_status")
                if signature_status == "external_signature_missing":
                    _add_once(gaps, "performance_external_signature_missing")
                elif signature_status == "external_signature_untrusted_key":
                    _add_once(gaps, "performance_external_signature_untrusted_key")
                elif signature_status == "external_signature_invalid":
                    _add_once(gaps, "performance_external_signature_invalid")
            elif (
                metrics.get("valid_runs") != recomputed.get("valid_runs")
                or metrics.get("meets_time_budget") is not (recomputed.get("p95_total_ms") is not None
                    and recomputed.get("p95_total_ms") <= recomputed.get("budgets", {}).get("p95_total_ms_limit", -1))
                or metrics.get("meets_memory_budget") is not (recomputed.get("max_peak_memory_mib") is not None
                    and recomputed.get("max_peak_memory_mib") <= recomputed.get("budgets", {}).get("peak_memory_mib_limit", -1))
            ):
                _add_once(blockers, "performance_summary_mismatch")
                valid = False

    return valid


_NONOFFICIAL_SOURCE_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:synthetic|mock|fixture|unofficial|non[-_ ]?official|test)(?:$|[^a-z0-9])",
    re.IGNORECASE,
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _verify_official_history(
    item: GateEvidence,
    *,
    candidate_version: str,
    candidate_digest: str | None,
    metrics: Mapping[str, Any],
    blockers: list[str],
    gaps: list[str],
    trusted_public_keys: Mapping[str, bytes | str] | None = None,
) -> bool:
    """Require a readable, hash-bound history and manifest chain for official status."""

    mock_only = (
        metrics.get("is_mock_suite") is True
        or metrics.get("evidence_tier") == "mock_mechanism_only"
        or metrics.get("official_frozen_evidence") is False
    )
    if mock_only or _NONOFFICIAL_SOURCE_RE.search(item.source if type(item.source) is str else ""):
        if metrics.get("official_frozen_evidence") is False and metrics.get("is_mock_suite") is False:
            trust_status = metrics.get("trust_status")
            if trust_status in {
                "external_signature_missing", "external_signature_invalid", "external_signature_untrusted_key"
            }:
                _add_once(gaps, trust_status)
                return False
        _add_once(gaps, "official_frozen_bench_not_run_mock_only")
        return False
    if not (
        item.measured is True
        and item.passed is True
        and metrics.get("is_mock_suite") is False
        and metrics.get("official_frozen_evidence") is True
        and metrics.get("evidence_tier") == "official_frozen"
        and metrics.get("run_status") == "completed"
    ):
        _add_once(gaps, "official_frozen_bench_not_run_mock_only")
        return False
    if (
        type(candidate_digest) is not str
        or item.candidate_digest != candidate_digest
        or not _SHA256_RE.fullmatch(candidate_digest)
    ):
        _add_once(gaps, "official_frozen_bench_candidate_identity_missing")
        return False

    from .release_bench import verify_release_history_evidence

    verification = verify_release_history_evidence(
        item.history_path,
        item.history_sha256,
        candidate_version=candidate_version,
        candidate_digest=candidate_digest,
        trusted_public_keys=trusted_public_keys,
    )
    status = verification.get("status")
    reason = verification.get("reason")
    if status == "verified":
        if (
            type(metrics.get("leaked_cases")) is not int
            or metrics.get("leaked_cases") != verification.get("leaked_cases")
            or type(metrics.get("false_passes")) is not int
            or metrics.get("false_passes") != verification.get("false_passes")
        ):
            _add_once(blockers, "release_history_metrics_mismatch")
            return False
        if verification.get("leaked_cases", 0) > 0 or verification.get("false_passes", 0) > 0:
            _add_once(blockers, "official_frozen_bench_violation")
            return False
        return True
    if status == "invalid":
        if reason == "candidate_digest_mismatch":
            _add_once(blockers, "candidate_digest_mismatch")
        else:
            _add_once(blockers, "release_history_integrity_failed")
        return False
    if reason in {
        "external_signature_missing", "external_signature_invalid", "external_signature_untrusted_key"
    }:
        _add_once(gaps, reason)
        return False
    _add_once(gaps, "official_frozen_bench_history_unavailable")
    return False


def _evaluate_current_item(
    item: GateEvidence,
    *,
    candidate_version: str,
    candidate_digest: str | None,
    required_platforms: Sequence[str],
    blockers: list[str],
    gaps: list[str],
    trusted_public_keys: Mapping[str, bytes | str] | None = None,
) -> bool | None:
    """Evaluate one current-candidate record and append durable findings."""

    if not isinstance(item.measured, bool):
        _add_once(blockers, f"invalid_field:{item.pillar}:measured")
    if not isinstance(item.passed, bool):
        _add_once(blockers, f"invalid_field:{item.pillar}:passed")
    if not isinstance(item.source, str) or not item.source.strip():
        _add_once(blockers, f"invalid_source:{item.pillar}")

    # Unmeasured records describe a gap. In particular, the historical mock
    # frozen-bench record must remain pending with no blocker for compatibility.
    if not item.measured:
        _add_once(gaps, f"unmeasured_evidence:{item.pillar}")

    metrics = item.metrics if isinstance(item.metrics, Mapping) else {}
    if item.pillar != "official_frozen_bench" and (
        _NONOFFICIAL_SOURCE_RE.search(item.source if type(item.source) is str else "")
        or any(
            type(metrics.get(name)) is str and _NONOFFICIAL_SOURCE_RE.search(metrics[name])
            for name in ("source", "evidence_tier")
        )
    ):
        _add_once(gaps, f"nonofficial_evidence_source:{item.pillar}")
    if item.measured:
        valid_metrics = _validate_metrics(
            item, blockers=blockers, gaps=gaps, trusted_public_keys=trusted_public_keys
        )
    else:
        valid_metrics = True

    official_verified: bool | None = None

    if item.pillar == "privacy_regression":
        leaked = metrics.get("leaked_cases")
        checkpoints = metrics.get("leaked_checkpoints")
        if _is_number(leaked) and leaked > 0 or _is_number(checkpoints) and checkpoints > 0:
            _add_once(blockers, "privacy_residual_leak")
        if item.measured and _is_number(metrics.get("completable_passed")) and metrics.get("completable_passed") <= 0:
            _add_once(blockers, "reject_all_privacy_regression")
        elif item.measured and not item.passed:
            _add_once(blockers, "privacy_regression_failed")

    elif item.pillar == "coverage_and_query":
        false_passes = metrics.get("false_passes")
        residual = metrics.get("any_residual_rate")
        if _is_number(false_passes) and false_passes > 0 or _is_number(residual) and residual > 0:
            _add_once(blockers, "coverage_or_residual_violation")
        completion = metrics.get("supported_completion_rate")
        if item.measured and _is_number(completion) and completion <= 0:
            _add_once(blockers, "reject_all_zero_completion")
        elif item.measured and not item.passed:
            _add_once(blockers, "coverage_and_query_failed")

    elif item.pillar == "official_frozen_bench":
        leaked = metrics.get("leaked_cases")
        false_passes = metrics.get("false_passes")
        if _is_number(leaked) and leaked > 0 or _is_number(false_passes) and false_passes > 0:
            _add_once(blockers, "official_frozen_bench_violation")
        elif item.measured and not item.passed:
            _add_once(blockers, "official_frozen_bench_failed")
        else:
            official_verified = _verify_official_history(
                item,
                candidate_version=candidate_version,
                candidate_digest=candidate_digest,
                metrics=metrics,
                blockers=blockers,
                gaps=gaps,
                trusted_public_keys=trusted_public_keys,
            )

    elif item.pillar == "performance":
        valid_runs = metrics.get("valid_runs")
        if item.measured and "protocol_report" not in metrics:
            _add_once(gaps, "performance_protocol_report_unavailable")
        if item.measured and _is_number(valid_runs) and valid_runs < 30:
            _add_once(gaps, "performance_insufficient_valid_runs")
        if item.measured and metrics.get("meets_time_budget") is False:
            _add_once(blockers, "performance_time_budget_exceeded")
        if item.measured and metrics.get("meets_memory_budget") is False:
            _add_once(blockers, "performance_memory_budget_exceeded")
        if item.measured and not item.passed and "performance_time_budget_exceeded" not in gaps:
            _add_once(gaps, "performance_check_not_met")

    elif item.pillar == "package_check":
        if item.measured and (not item.passed or metrics.get("clean_install") is not True):
            _add_once(blockers, "package_check_failed")

    elif item.pillar == "platform_matrix":
        verified = metrics.get("verified_platforms", ())
        if isinstance(verified, Sequence) and not isinstance(verified, (str, bytes)):
            verified_set = {str(platform).lower() for platform in verified}
        else:
            verified_set = set()
        missing = [platform for platform in required_platforms if platform.lower() not in verified_set]
        for platform in missing:
            _add_once(gaps, f"missing_platform:{platform}")
        platform_metrics = metrics.get("platform_verifications")
        expected_memory_metric = {
            "windows": "windows_peak_working_set_mib",
            "linux": "posix_ru_maxrss_mib",
            "macos": "posix_ru_maxrss_mib",
        }
        for platform in required_platforms:
            platform_key = platform.lower()
            if platform_key not in verified_set:
                continue
            verification = platform_metrics.get(platform_key) if isinstance(platform_metrics, Mapping) else None
            expected_metric = expected_memory_metric.get(platform_key)
            if not isinstance(verification, Mapping):
                _add_once(gaps, f"missing_platform_verification_record:{platform}")
                continue
            actual_metric = verification.get("memory_metric")
            if actual_metric is None:
                _add_once(gaps, f"missing_platform_memory_metric:{platform}")
            elif actual_metric != expected_metric:
                _add_once(blockers, f"platform_memory_metric_mismatch:{platform}")
            machine = verification.get("verification_machine")
            required_machine_fields = ("os", "release", "arch", "python")
            if not isinstance(machine, Mapping) or any(
                type(machine.get(name)) is not str or not machine.get(name).strip()
                for name in required_machine_fields
            ):
                _add_once(gaps, f"missing_platform_verification_machine:{platform}")
            else:
                actual_os = machine["os"].strip().casefold()
                expected_os = {"macos": "darwin"}.get(platform_key, platform_key)
                if actual_os not in {expected_os, f"{expected_os}-latest"}:
                    _add_once(blockers, f"platform_verification_machine_mismatch:{platform}")
                elif _NONOFFICIAL_SOURCE_RE.search(json.dumps(dict(machine), sort_keys=True)):
                    _add_once(gaps, f"unofficial_platform_verification:{platform}")
        if item.measured and not item.passed and not missing:
            _add_once(blockers, "platform_matrix_failed")

    # A measured failed item in an otherwise unhandled pillar is still a hard
    # failure. This also protects future pillars from accidentally passing.
    if item.measured and not item.passed and item.pillar not in REQUIRED_PILLARS:
        _add_once(blockers, f"evidence_failed:{item.pillar}")
    if item.measured and not valid_metrics and item.pillar not in REQUIRED_PILLARS:
        _add_once(blockers, f"invalid_metrics:{item.pillar}")
    return official_verified


def evaluate_release_gate(
    *,
    candidate_version: str,
    evidence_items: Sequence[GateEvidence],
    required_platforms: Sequence[str] = ("windows", "linux"),
    candidate_digest: str | None = None,
    trusted_public_keys: Mapping[str, bytes | str] | None = None,
) -> dict[str, Any]:
    """Evaluate technical readiness vs release decision with explicit blockers and gaps.

    Every current-candidate evidence record is considered. A record is stale
    when its version differs from ``candidate_version`` or when an explicit
    ``candidate_digest`` does not match. Stale records are returned separately
    and never replace missing current evidence.
    """

    blockers: list[str] = []
    gaps: list[str] = []
    stale_evidence: list[dict[str, Any]] = []
    current_by_pillar: dict[str, list[GateEvidence]] = {pillar: [] for pillar in REQUIRED_PILLARS}
    stale_pillars: set[str] = set()
    verified_official_records: list[bool] = []

    if not isinstance(candidate_version, str) or not candidate_version.strip():
        _add_once(blockers, "invalid_candidate_version")
    if candidate_digest is not None and (
        type(candidate_digest) is not str or _SHA256_RE.fullmatch(candidate_digest) is None
    ):
        _add_once(blockers, "invalid_candidate_digest")

    for item in evidence_items:
        if not isinstance(item.pillar, str) or not item.pillar.strip():
            _add_once(blockers, "invalid_evidence_identity:pillar")
            stale_evidence.append(item.to_public_dict())
            continue
        if not isinstance(item.version, str) or not item.version.strip():
            _add_once(blockers, f"invalid_evidence_identity:version:{item.pillar}")
            stale_evidence.append(item.to_public_dict())
            continue
        if item.candidate_digest is not None and (
            not isinstance(item.candidate_digest, str) or not item.candidate_digest.strip()
        ):
            _add_once(blockers, f"invalid_evidence_identity:digest:{item.pillar}")
            stale_evidence.append(item.to_public_dict())
            continue
        digest_matches = candidate_digest is None or item.candidate_digest == candidate_digest
        version_matches = item.version == candidate_version
        if not version_matches or not digest_matches:
            stale_evidence.append(item.to_public_dict())
            stale_pillars.add(item.pillar)
            continue
        current_by_pillar.setdefault(item.pillar, []).append(item)

    if not evidence_items:
        _add_once(gaps, "empty_evidence_manifest")

    for pillar in REQUIRED_PILLARS:
        records = current_by_pillar.get(pillar, [])
        if not records:
            _add_once(gaps, f"missing_evidence:{pillar}")
            continue
        # Evaluate every record. In particular, do not let a later pass replace
        # a previous failed record for the same pillar.
        for item in records:
            verified_official = _evaluate_current_item(
                item,
                candidate_version=candidate_version,
                candidate_digest=candidate_digest,
                required_platforms=required_platforms,
                blockers=blockers,
                gaps=gaps,
                trusted_public_keys=trusted_public_keys,
            )
            if pillar == "official_frozen_bench":
                verified_official_records.append(verified_official is True)

    # Stale evidence is informational when a complete current record exists for
    # the same pillar. It creates a gap only when it is the sole evidence for
    # that pillar, preserving the historical cross-version pending behavior.
    for pillar in sorted(stale_pillars):
        if not current_by_pillar.get(pillar):
            if any(
                isinstance(item.pillar, str)
                and item.pillar == pillar
                and item.version != candidate_version
                for item in evidence_items
            ):
                _add_once(gaps, f"version_mismatch:{pillar}")
            elif candidate_digest is not None:
                _add_once(gaps, f"digest_mismatch:{pillar}")

    # Unknown pillars are still evidence. A measured failure blocks release,
    # while an unmeasured extension remains an explicit pending gap.
    for pillar in sorted(key for key in current_by_pillar if key not in REQUIRED_PILLARS):
        for item in current_by_pillar[pillar]:
            _evaluate_current_item(
                item,
                candidate_version=candidate_version,
                candidate_digest=candidate_digest,
                required_platforms=required_platforms,
                blockers=blockers,
                gaps=gaps,
                trusted_public_keys=trusted_public_keys,
            )

    if blockers:
        technical_status = "blocked"
        release_decision = "blocked"
    elif gaps:
        technical_status = "pending_verification"
        release_decision = "pending_verification"
    else:
        technical_status = "pass"
        # Even when all technical pillars pass, release remains an explicit owner decision.
        release_decision = "ready_for_owner_approval"

    official_items = current_by_pillar.get("official_frozen_bench", [])
    official_frozen_evidence = bool(official_items) and len(verified_official_records) == len(official_items) and all(
        verified_official_records
    ) and all(
        isinstance(ev.metrics, Mapping)
        and type(ev.metrics.get("leaked_cases")) is int
        and ev.metrics.get("leaked_cases") == 0
        and type(ev.metrics.get("false_passes")) is int
        and ev.metrics.get("false_passes") == 0
        for ev in official_items
    )

    return {
        "format": "traceveil-v2-release-gate-v1",
        "version": 1,
        "candidate_version": candidate_version,
        "candidate_digest": candidate_digest,
        "technical_status": technical_status,
        "release_decision": release_decision,
        "blockers": list(blockers),
        "gaps": list(gaps),
        "stale_evidence": stale_evidence,
        "evidence": [ev.to_public_dict() for ev in evidence_items],
        "official_frozen_evidence": official_frozen_evidence,
    }
