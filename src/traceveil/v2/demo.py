"""Offline synthetic demonstration with actual results checked before output."""

from collections import Counter
import json

from ..core import TraceVeilError
from .case504_query import _read_case_json, run_case504_comparisons
from .contracts import EnvelopeFormat
from .demo_sample import generate_demo_share_sample, load_frozen_demo_bytes


EXPECTED_TRUTH = [("G1", "A1", "TimeoutError", 42)]
EXPECTED_MATCHES = {
    "uniform_mask": [("G1", "A1", "TimeoutError", 42), ("G1", "A2", "RetryOK", 88)],
    "per_file_alias": [],
    "swapped_app_alias": [("G1", "A2", "RetryOK", 88)],
    "consistent_alias": [("G1", "A1", "TimeoutError", 42)],
}
_REASONS = {
    "uniform_mask": "wrong merge: both application records join the failed request",
    "per_file_alias": "broken link: the application request cannot be found",
    "swapped_app_alias": "same count, wrong request: RetryOK at line 88",
    "consistent_alias": "exact answer: TimeoutError at line 42",
}
_FIXED_FORBIDDEN = (
    "DEMO_ONLY_NOT_A_CREDENTIAL", "demo_user", "/home/demo_user/shop/client.py", "r-17", "r-28",
)


def _require(condition):
    if not condition:
        raise TraceVeilError("demo_assertion_failed")


def _check_sample(bundle, forbidden):
    for candidate, kind in ((bundle.candidate_markdown, EnvelopeFormat.MARKDOWN),
                            (bundle.candidate_jsonl, EnvelopeFormat.JSONL)):
        payload = candidate.payload_bytes
        _require(payload == load_frozen_demo_bytes(kind))
        text = payload.decode("utf-8")
        _require(not any(value in text for value in forbidden))
    # Read actual final JSONL bytes independently, not generator maps or claims.
    rows = [json.loads(line) for line in bundle.candidate_jsonl.payload_bytes.decode("utf-8").splitlines()]
    _require(len(rows) == 5 and rows[0]["synthetic_demo"] is True)
    _require([(row["source"], row["record"]) for row in rows[1:]] == [(1, 1), (1, 2), (2, 1), (2, 2)])
    fields = [row["fields"] for row in rows[1:]]
    _require([row["status"] for row in fields[:2]] == [504, 200])
    _require([(row["event"], row["line"]) for row in fields[2:]] == [("TimeoutError", 42), ("RetryOK", 88)])
    _require(fields[0]["request"] == fields[2]["request"])
    _require(fields[1]["request"] == fields[3]["request"])
    _require(fields[0]["request"] != fields[1]["request"])
    _require(tuple(bundle.summary["removed_categories"]) == ("credential", "path_prefix"))
    _require(not any(value in json.dumps(dict(bundle.summary), ensure_ascii=False) for value in forbidden))


def build_demo_summary():
    """Compute, cross-check and allowlist all output before printing anything."""
    result = run_case504_comparisons()
    _require(result["expected_answers"] == EXPECTED_TRUTH)
    _require(result["baseline"] == Counter(EXPECTED_TRUTH))
    _require([case["name"] for case in result["comparisons"]] == list(EXPECTED_MATCHES))
    cases = []
    for case in result["comparisons"]:
        name = case["name"]
        expected = EXPECTED_MATCHES[name]
        expected_status = "PASS" if name == "consistent_alias" else "FAIL"
        _require(case["matches"] == expected)
        _require(case["match_counts"] == Counter(expected))
        _require(case["matches_truth"] is (name == "consistent_alias"))
        _require(case["legacy_report"]["status"] == expected_status)
        cases.append({
            "name": name, "answers": case["matches"], "count": sum(case["match_counts"].values()),
            "legacy_status": expected_status, "explanation": _REASONS[name],
        })
    _require(cases[2]["count"] == cases[3]["count"] == 1)
    _require(cases[2]["answers"] != cases[3]["answers"])
    truth = _read_case_json("ground_truth.json")
    forbidden = set(_FIXED_FORBIDDEN)
    for values in truth["privacy_test_values"].values():
        _require(type(values) is list and all(type(value) is str and value for value in values))
        forbidden.update(values)
    _check_sample(generate_demo_share_sample(), forbidden)
    summary = {
        "format": "traceveil-demo-v1", "synthetic_demo": True, "status": "PASS",
        "truth": result["expected_answers"], "cases": cases,
        "removed_categories": ["credential", "path_prefix"],
        "preserved_fields": ["status", "event", "line", "file_basename"],
        "limitations": ["synthetic_demo_only", "fixed_demo_aliases_not_for_real_logs", "single_bundled_504_case_only"],
    }
    _require(not any(value in json.dumps(summary, ensure_ascii=False) for value in forbidden))
    return summary


def render_demo_summary(summary):
    lines = ["TraceVeil SYNTHETIC DEMO | offline bundled data | no real logs", ""]
    for case in summary["cases"]:
        labels = "+".join(answer[1] for answer in case["answers"]) or "empty"
        lines.append(f"{case['name']}: {labels} | count={case['count']} | legacy={case['legacy_status']}")
        for gateway, app, event, line in case["answers"]:
            lines.append(f"  ({gateway},{app},{event},{line})")
        lines.append("  " + case["explanation"])
    lines.extend([
        "", "The last two results have the same count (1 == 1), but identify different requests.",
        "Only (G1,A1,TimeoutError,42) finds the actual timed-out request.",
        "Removed risk categories: " + ", ".join(summary["removed_categories"]),
        "Preserved diagnostic fields: " + ", ".join(summary["preserved_fields"]),
        "Coverage limits: " + ", ".join(summary["limitations"]),
        "PASS: every expected result and final synthetic share sample was checked.",
    ])
    return "\n".join(lines) + "\n"
