"""Validate public report JSON using the same field rules as the immutable models.

Validation only inspects the document. It never invokes candidate generation,
verification, or the service layer.
"""

from __future__ import annotations

from importlib.resources import files
import json
from typing import Any

from . import contracts
from .report_extensions import ExtensionValidationError, RAW_PATH_RE, SAFE_VALUE_RE, validate_report_extensions

REPORT_FORMAT_V1 = contracts.REPORT_FORMAT
REPORT_FORMAT_V2 = contracts.REPORT_FORMAT_V2
SUPPORTED_REPORT_VERSIONS = frozenset({1, 2})
LEGACY_FORMAT_V1 = contracts.LEGACY_AUDIT_FORMAT

ALLOWED_MODES = contracts.PUBLIC_REPORT_MODES
ALLOWED_PROFILES = contracts.SUPPORTED_PROFILES
ALLOWED_SECTION_NAMES = contracts.REPORT_SECTION_NAMES
ALLOWED_SECTION_STATUSES = frozenset(status.value for status in contracts.SectionStatus)
ALLOWED_SEVERITIES = contracts.ALLOWED_SEVERITIES
REQUIRED_TOP_LEVEL_KEYS = contracts.REQUIRED_REPORT_KEYS
OPTIONAL_TOP_LEVEL_KEYS = contracts.OPTIONAL_REPORT_KEYS
REQUIRED_SECTION_KEYS = contracts.REQUIRED_SECTION_KEYS
REQUIRED_METRIC_KEYS = contracts.REQUIRED_METRIC_KEYS
REQUIRED_ISSUE_KEYS = contracts.REQUIRED_ISSUE_KEYS
ALLOWED_ISSUE_KEYS = REQUIRED_ISSUE_KEYS | contracts.OPTIONAL_ISSUE_KEYS


class ReportContractError(ValueError):
    """Fixed-code report contract validation error (never echoes raw values)."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _require_nonneg_int(val: Any, code: str) -> int:
    if type(val) is not int or val < 0:
        raise ReportContractError(code)
    return val


def _reject_path_like(value: Any) -> None:
    if type(value) is str and RAW_PATH_RE.search(value):
        raise ReportContractError("raw_path_forbidden")


def _validate_header(document: dict[str, Any]) -> None:
    if REQUIRED_TOP_LEVEL_KEYS - document.keys():
        raise ReportContractError("missing_required_key")
    contracts.validate_version("report", document["format"], document["version"])
    allowed = REQUIRED_TOP_LEVEL_KEYS | OPTIONAL_TOP_LEVEL_KEYS
    if document["format"] == REPORT_FORMAT_V2:
        if "query_summary" not in document:
            raise ReportContractError("missing_required_key")
        allowed = allowed | {"query_summary"}
    if document.keys() - allowed:
        raise ReportContractError("unexpected_top_level_key")
    if type(document["mode"]) is not str or document["mode"] not in ALLOWED_MODES:
        raise ReportContractError("invalid_mode")
    if type(document["profile"]) is not str or document["profile"] not in ALLOWED_PROFILES:
        raise ReportContractError("invalid_profile")
    if type(document["exit_code"]) is not int or document["exit_code"] not in (0, 1, 2, 3):
        raise ReportContractError("invalid_exit_code")
    if type(document["synthetic_demo"]) is not bool:
        raise ReportContractError("invalid_synthetic_demo_flag")


def _section_status(section: Any, name: str) -> contracts.SectionStatus:
    try:
        return contracts.SectionResult.from_dict(section, expected_name=name).status
    except contracts.ContractError as exc:
        if exc.code in {"invalid_reason_code", "invalid_unicode"}:
            for reason in section["reason_codes"]:
                _reject_path_like(reason)
        code = {
            "invalid_section_result": "invalid_section_shape",
            "missing_required_field": "invalid_section_shape",
            "unexpected_field": "invalid_section_shape",
            "invalid_section_name": "section_name_mismatch",
            "invalid_count": "invalid_section_count",
            "invalid_unicode": "invalid_reason_code",
        }.get(exc.code, exc.code)
        raise ReportContractError(code) from None


def _validate_exit_code(document: dict[str, Any]) -> None:
    sections = document["sections"]
    if type(sections) is not dict or sections.keys() != contracts.ALLOWED_SECTIONS:
        raise ReportContractError("invalid_sections")
    statuses = [_section_status(sections[name], name) for name in ALLOWED_SECTION_NAMES]
    try:
        metrics = contracts.CoverageMetrics.from_dict(document["metrics"])
    except contracts.ContractError as exc:
        code = "invalid_metric_value" if exc.code == "invalid_count" else "invalid_metrics"
        raise ReportContractError(code) from None
    if document["exit_code"] != contracts.compute_exit_code(*statuses, metrics=metrics):
        raise ReportContractError("inconsistent_exit_code")


def _validate_issue(issue: Any) -> None:
    if type(issue) is not dict:
        raise ReportContractError("invalid_issue_item")
    # External reports use the three visible sections and lowercase rule IDs.
    if "section" in issue and issue["section"] not in ALLOWED_SECTION_NAMES:
        raise ReportContractError("invalid_issue_section")
    rule_id = issue.get("rule_id")
    if type(rule_id) is str and not SAFE_VALUE_RE.fullmatch(rule_id):
        _reject_path_like(rule_id)
        raise ReportContractError("invalid_issue_metadata")
    try:
        contracts.IssueRef.from_dict(issue)
    except contracts.ContractError as exc:
        for key in ("code", "category", "rule_id"):
            _reject_path_like(issue.get(key))
        code = {
            "missing_required_field": "invalid_issue_keys",
            "unexpected_field": "invalid_issue_keys",
            "invalid_position": "invalid_issue_coord",
            "invalid_span": "invalid_issue_span",
            "invalid_finding_category": "invalid_issue_metadata",
            "invalid_rule_id": "invalid_issue_metadata",
            "invalid_unicode": "invalid_issue_code",
        }.get(exc.code, exc.code)
        raise ReportContractError(code) from None


def _validate_issues(document: dict[str, Any]) -> None:
    issue_count = _require_nonneg_int(document["issue_count"], "invalid_issue_count")
    limited = document["limited"]
    if type(limited) is not bool:
        raise ReportContractError("invalid_limited_flag")
    issues = document["issues"]
    if type(issues) is not list:
        raise ReportContractError("invalid_issues_list")
    if issue_count < len(issues):
        raise ReportContractError("inconsistent_issue_count")
    if limited != (issue_count > len(issues)):
        raise ReportContractError("inconsistent_limited_flag")
    for issue in issues:
        _validate_issue(issue)


def validate_v2_report(document: Any) -> dict[str, Any]:
    """Validate either public report version and return the original JSON object."""
    if type(document) is not dict:
        raise ReportContractError("report_not_object")
    try:
        _validate_header(document)
        _validate_exit_code(document)
        _validate_issues(document)
        if "extensions" in document:
            validate_report_extensions(document["extensions"])
        if "query_summary" in document:
            contracts.validate_query_summary(document["query_summary"])
    except (contracts.ContractError, ExtensionValidationError) as exc:
        raise ReportContractError(exc.code) from None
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
