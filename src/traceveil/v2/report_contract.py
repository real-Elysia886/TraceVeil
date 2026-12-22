"""Standalone validator and frozen examples for ``traceveil-v2-report-v1`` (V2-05-01).

Pure Python standard library only so CLI, service, and third-party callers can
validate V2 reports with the exact same lightweight validator without importing
TraceVeil internals.
"""

from __future__ import annotations

from importlib.resources import files
import json
import re
from typing import Any

REPORT_FORMAT_V1 = "traceveil-v2-report-v1"
REPORT_FORMAT_V2 = "traceveil-v2-report-v2"
SUPPORTED_REPORT_VERSIONS: frozenset[int] = frozenset({1, 2})
LEGACY_FORMAT_V1 = "traceveil-audit-v1"

ALLOWED_MODES: frozenset[str] = frozenset({"scan", "prepare", "audit"})
ALLOWED_PROFILES: frozenset[str] = frozenset({"request", "traceback", "terminal", "mixed", "demo_504"})
ALLOWED_SECTION_NAMES: tuple[str, ...] = ("privacy", "utility", "coverage")
ALLOWED_SECTION_STATUSES: frozenset[str] = frozenset({"pass", "fail", "review", "error", "na"})
ALLOWED_SEVERITIES: frozenset[str] = frozenset({"info", "review", "fail", "error"})

REQUIRED_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {
        "format",
        "version",
        "mode",
        "profile",
        "exit_code",
        "sections",
        "metrics",
        "issue_count",
        "limited",
        "issues",
        "synthetic_demo",
    }
)
OPTIONAL_TOP_LEVEL_KEYS: frozenset[str] = frozenset({"extensions"})

REQUIRED_SECTION_KEYS: frozenset[str] = frozenset(
    {"name", "status", "reason_codes", "checked_count", "issue_count"}
)
REQUIRED_METRIC_KEYS: frozenset[str] = frozenset(
    {
        "source_count",
        "parsed_records",
        "effective_entities",
        "comparable_links",
        "uncovered_segments",
        "applicable_queries",
    }
)
ALLOWED_ISSUE_KEYS: frozenset[str] = frozenset(
    {"code", "section", "severity", "source", "record", "line", "span", "category", "rule_id"}
)
REQUIRED_ISSUE_KEYS: frozenset[str] = frozenset({"code", "section", "severity"})

_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,79}$")
_EXT_KEY_RE = re.compile(r"^x_[a-z0-9][a-z0-9_]{0,61}$")
_RAW_PATH_RE = re.compile(
    r"(?:/(?:home|Users|var|etc|tmp|opt|root)/|[A-Za-z]:[/\\]|\\\\[^\\\s]+\\|file://)"
)


class ReportContractError(ValueError):
    """Fixed-code report contract validation error (never echoes raw values)."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _require_nonneg_int(val: Any, code: str) -> int:
    if type(val) is not int or val < 0:
        raise ReportContractError(code)
    return val


def _require_pos_int(val: Any, code: str) -> int:
    if type(val) is not int or val < 1:
        raise ReportContractError(code)
    return val


def _require_safe_code_string(val: Any, code: str) -> str:
    if type(val) is not str or not _CODE_RE.fullmatch(val):
        raise ReportContractError(code)
    return val


def _reject_path_like(val: str) -> None:
    if _RAW_PATH_RE.search(val):
        raise ReportContractError("raw_path_forbidden")


def _compute_expected_exit(sections: dict[str, dict[str, Any]], metrics: dict[str, int]) -> int:
    statuses = [sections[name]["status"] for name in ALLOWED_SECTION_NAMES]
    if "error" in statuses:
        return 2
    if "fail" in statuses:
        return 1
    if "review" in statuses or all(st == "na" for st in statuses):
        return 3
    if (
        metrics["uncovered_segments"] > 0
        or metrics["source_count"] == 0
        or metrics["parsed_records"] == 0
    ):
        return 3
    return 0


def validate_v2_report(document: Any) -> dict[str, Any]:
    """Validate a ``traceveil-v2-report-v1`` JSON object; raises ``ReportContractError`` on failure."""
    if type(document) is not dict:
        raise ReportContractError("report_not_object")

    keys = set(document)
    if REQUIRED_TOP_LEVEL_KEYS - keys:
        raise ReportContractError("missing_required_key")

    report_format = document["format"]
    if report_format not in {REPORT_FORMAT_V1, REPORT_FORMAT_V2}:
        raise ReportContractError("unsupported_format")
    version = document["version"]
    expected_version = 2 if report_format == REPORT_FORMAT_V2 else 1
    if type(version) is not int or type(version) is bool or version != expected_version:
        raise ReportContractError("unsupported_version")
    is_report_v2 = report_format == REPORT_FORMAT_V2
    allowed_top_level = REQUIRED_TOP_LEVEL_KEYS | OPTIONAL_TOP_LEVEL_KEYS
    if is_report_v2:
        allowed_top_level = allowed_top_level | {"query_summary"}
    if keys - allowed_top_level:
        raise ReportContractError("unexpected_top_level_key")
    if is_report_v2 and "query_summary" not in document:
        raise ReportContractError("missing_required_key")
    if not is_report_v2 and "query_summary" in document:
        raise ReportContractError("unexpected_top_level_key")

    if type(document["mode"]) is not str or document["mode"] not in ALLOWED_MODES:
        raise ReportContractError("invalid_mode")
    if type(document["profile"]) is not str or document["profile"] not in ALLOWED_PROFILES:
        raise ReportContractError("invalid_profile")

    exit_code = document["exit_code"]
    if type(exit_code) is not int or exit_code not in (0, 1, 2, 3):
        raise ReportContractError("invalid_exit_code")
    if type(document["synthetic_demo"]) is not bool:
        raise ReportContractError("invalid_synthetic_demo_flag")

    # Validate sections.
    raw_sections = document["sections"]
    if type(raw_sections) is not dict or set(raw_sections) != set(ALLOWED_SECTION_NAMES):
        raise ReportContractError("invalid_sections")
    for sec_name in ALLOWED_SECTION_NAMES:
        sec = raw_sections[sec_name]
        if type(sec) is not dict or set(sec) != REQUIRED_SECTION_KEYS:
            raise ReportContractError("invalid_section_shape")
        if sec["name"] != sec_name:
            raise ReportContractError("section_name_mismatch")
        if type(sec["status"]) is not str or sec["status"] not in ALLOWED_SECTION_STATUSES:
            raise ReportContractError("invalid_section_status")
        rcodes = sec["reason_codes"]
        if type(rcodes) is not list:
            raise ReportContractError("invalid_reason_codes")
        for rc in rcodes:
            if type(rc) is str:
                _reject_path_like(rc)
            _require_safe_code_string(rc, "invalid_reason_code")
        _require_nonneg_int(sec["checked_count"], "invalid_section_count")
        _require_nonneg_int(sec["issue_count"], "invalid_section_count")

    # Validate metrics.
    raw_metrics = document["metrics"]
    if type(raw_metrics) is not dict or set(raw_metrics) != REQUIRED_METRIC_KEYS:
        raise ReportContractError("invalid_metrics")
    for mk in REQUIRED_METRIC_KEYS:
        _require_nonneg_int(raw_metrics[mk], "invalid_metric_value")

    # Validate exit code consistency with section statuses and coverage invariants.
    expected_exit = _compute_expected_exit(raw_sections, raw_metrics)
    if exit_code != expected_exit:
        raise ReportContractError("inconsistent_exit_code")

    # Validate issues and truncation counts.
    issue_count = _require_nonneg_int(document["issue_count"], "invalid_issue_count")
    limited = document["limited"]
    if type(limited) is not bool:
        raise ReportContractError("invalid_limited_flag")
    raw_issues = document["issues"]
    if type(raw_issues) is not list:
        raise ReportContractError("invalid_issues_list")
    if issue_count < len(raw_issues):
        raise ReportContractError("inconsistent_issue_count")
    if limited != (issue_count > len(raw_issues)):
        raise ReportContractError("inconsistent_limited_flag")

    for iss in raw_issues:
        if type(iss) is not dict:
            raise ReportContractError("invalid_issue_item")
        ikeys = set(iss)
        if REQUIRED_ISSUE_KEYS - ikeys or ikeys - ALLOWED_ISSUE_KEYS:
            raise ReportContractError("invalid_issue_keys")
        if type(iss["code"]) is str:
            _reject_path_like(iss["code"])
        _require_safe_code_string(iss["code"], "invalid_issue_code")
        if type(iss["section"]) is not str or iss["section"] not in ALLOWED_SECTION_NAMES:
            raise ReportContractError("invalid_issue_section")
        if type(iss["severity"]) is not str or iss["severity"] not in ALLOWED_SEVERITIES:
            raise ReportContractError("invalid_issue_severity")
        for opt_int_key in ("source", "record", "line"):
            if opt_int_key in iss and iss[opt_int_key] is not None:
                _require_pos_int(iss[opt_int_key], "invalid_issue_coord")
        if "span" in iss and iss["span"] is not None:
            sp = iss["span"]
            if type(sp) is not dict or set(sp) != {"start", "end"}:
                raise ReportContractError("invalid_issue_span")
            s = _require_nonneg_int(sp["start"], "invalid_issue_span")
            e = _require_nonneg_int(sp["end"], "invalid_issue_span")
            if e <= s:
                raise ReportContractError("invalid_issue_span")
        for opt_code_key in ("category", "rule_id"):
            if opt_code_key in iss and iss[opt_code_key] is not None:
                if type(iss[opt_code_key]) is str:
                    _reject_path_like(iss[opt_code_key])
                _require_safe_code_string(iss[opt_code_key], "invalid_issue_metadata")

    # Validate optional extensions namespace: strictly x_-prefixed keys with safe values only.
    if "extensions" in document:
        ext = document["extensions"]
        if type(ext) is not dict:
            raise ReportContractError("invalid_extensions")
        for ek, ev in ext.items():
            if type(ek) is not str or not _EXT_KEY_RE.fullmatch(ek):
                raise ReportContractError("invalid_extension_key")
            if ek in REQUIRED_TOP_LEVEL_KEYS:
                raise ReportContractError("extension_overrides_core")
            if type(ev) is str:
                _reject_path_like(ev)
                if not _CODE_RE.fullmatch(ev):
                    raise ReportContractError("unsafe_extension_value")
            elif type(ev) not in (int, bool):
                raise ReportContractError("invalid_extension_value")

    if is_report_v2:
        summary = document.get("query_summary")
        if type(summary) is not dict:
            raise ReportContractError("invalid_query_summary")
        kind = summary.get("kind")
        allowed_counts = {"matched_count", "missing_match_count", "extra_match_count"}
        if kind == "default":
            if set(summary) != {"kind"}:
                raise ReportContractError("invalid_query_summary")
        elif kind == "http_status":
            if set(summary) not in ({"kind", "status"}, {"kind", "status", *allowed_counts}):
                raise ReportContractError("invalid_query_summary")
            if type(summary.get("status")) is not int or type(summary.get("status")) is bool or not 100 <= summary["status"] <= 599:
                raise ReportContractError("invalid_query_summary")
        elif kind == "missing_module":
            if set(summary) not in ({"kind", "allowed_module_count"}, {"kind", "allowed_module_count", *allowed_counts}):
                raise ReportContractError("invalid_query_summary")
            if type(summary.get("allowed_module_count")) is not int or type(summary.get("allowed_module_count")) is bool or summary["allowed_module_count"] < 0:
                raise ReportContractError("invalid_query_summary")
        else:
            raise ReportContractError("invalid_query_summary")
        for key in allowed_counts & set(summary):
            if type(summary[key]) is not int or type(summary[key]) is bool or summary[key] < 0:
                raise ReportContractError("invalid_query_summary")

    return document


def validate_legacy_audit_report(document: Any) -> dict[str, Any]:
    """Validate 0.1.0 ``traceveil-audit-v1`` legacy report structure."""
    if type(document) is not dict:
        raise ReportContractError("legacy_report_not_object")
    required = {
        "format",
        "status",
        "before_records",
        "after_records",
        "aligned_records",
        "scope",
        "namespaces",
        "issue_count",
        "counts",
        "issues",
        "limited",
    }
    if required - set(document):
        raise ReportContractError("legacy_missing_required_key")
    if document["format"] != LEGACY_FORMAT_V1:
        raise ReportContractError("legacy_unsupported_format")
    if document["status"] not in ("PASS", "FAIL"):
        raise ReportContractError("legacy_invalid_status")
    _require_nonneg_int(document["before_records"], "legacy_invalid_count")
    _require_nonneg_int(document["after_records"], "legacy_invalid_count")
    _require_nonneg_int(document["aligned_records"], "legacy_invalid_count")
    _require_nonneg_int(document["issue_count"], "legacy_invalid_count")
    if type(document["limited"]) is not bool:
        raise ReportContractError("legacy_invalid_flag")
    if type(document["issues"]) is not list:
        raise ReportContractError("legacy_invalid_issues")
    if type(document["namespaces"]) is not dict or type(document["counts"]) is not dict:
        raise ReportContractError("legacy_invalid_mapping")
    return document


def load_frozen_report_example(name: str) -> dict[str, Any]:
    """Load one of the four frozen V2 report examples (pass/fail/error/review)."""
    if name not in ("pass", "fail", "error", "review"):
        raise ReportContractError("unknown_report_example")
    raw = (
        files("traceveil.v2")
        .joinpath("data", "report_examples", f"{name}.json")
        .read_text(encoding="utf-8")
    )
    return json.loads(raw)
