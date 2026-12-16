"""Synthetic 504 comparisons with a query independent of the legacy verifier.

Record identity comes exclusively from the two input sequences, never their
optional id fields. This demonstration is not a general input parser or audit.
"""

from collections import Counter
from importlib.resources import files
import json

from ..core import TraceVeilError, load_schema, verify


def _read_case_json(name, *, lines=False):
    try:
        text = files("traceveil.v2").joinpath("data", "case504", name).read_text(encoding="utf-8")
        return [json.loads(line) for line in text.splitlines()] if lines else json.loads(text)
    except (OSError, ValueError, UnicodeError):
        raise TraceVeilError("demo_data_error") from None


def load_case504(noid=False):
    """Load only the known package fixtures; no external path is accepted."""
    if type(noid) is not bool:
        raise TraceVeilError("invalid_demo_option")
    suffix = "_noid" if noid else ""
    return (_read_case_json(f"gateway{suffix}.jsonl", lines=True),
            _read_case_json(f"app{suffix}.jsonl", lines=True))


def _request(value):
    return type(value) in (str, int) and value != ""


def query_504_matches(gateway_records, app_records):
    """Return a Counter of (G position, A position, event, line) answers.

Only strictly typed, nonempty request identifiers join. Repeated records retain
their distinct physical positions and never disappear through set conversion.
This function neither calls nor inspects any verification result.
"""
    matches = Counter()
    for g_index, gateway in enumerate(gateway_records, 1):
        request = gateway.get("request_id")
        status = gateway.get("status")
        if type(status) is not int or status != 504 or not _request(request):
            continue
        for a_index, app in enumerate(app_records, 1):
            other = app.get("req")
            if not _request(other) or type(request) is not type(other) or request != other:
                continue
            event, line = app.get("event"), app.get("line")
            if type(event) is not str or not event or type(line) is not int or line < 1:
                continue
            matches[(f"G{g_index}", f"A{a_index}", event, line)] += 1
    return matches


def sorted_matches(matches):
    """Expand the multiset to an ordered list without dropping multiplicities."""
    return sorted(matches.elements())


def _projection(gateway, app):
    return ([{key: row[key] for key in ("request_id", "status")} for row in gateway],
            [{key: row[key] for key in ("req", "event", "line")} for row in app])


def build_comparison_candidates(gateway, app):
    """Build the four deterministic demonstration candidates in fresh objects."""
    if len(gateway) != 2 or len(app) != 2:
        raise TraceVeilError("invalid_demo_case")
    first, second = gateway[0].get("request_id"), gateway[1].get("request_id")
    if not _request(first) or not _request(second) or first == second:
        raise TraceVeilError("invalid_demo_case")
    originals = ((type(first), first), (type(second), second))
    modes = {
        "uniform_mask": (("X", "X"), ("X", "X")),
        "per_file_alias": (("G_X", "G_Y"), ("A_X", "A_Y")),
        "swapped_app_alias": (("X", "Y"), ("Y", "X")),
        "consistent_alias": (("X", "Y"), ("X", "Y")),
    }
    candidates = {}
    for name, (gateway_aliases, app_aliases) in modes.items():
        projected_gateway, projected_app = _projection(gateway, app)
        for rows, field, aliases in ((projected_gateway, "request_id", gateway_aliases),
                                     (projected_app, "req", app_aliases)):
            mapping = dict(zip(originals, aliases))
            for row in rows:
                key = (type(row[field]), row[field])
                if key not in mapping:
                    raise TraceVeilError("invalid_demo_case")
                row[field] = mapping[key]
        candidates[name] = projected_gateway, projected_app
    return candidates


def run_case504_comparisons(noid=False):
    """Return actual query answers and separate legacy reports for cli demo.

Expected answers are read from the independently handwritten ground truth, not
from either the query or verifier. Callers must check both actual results and
the expected acceptance/rejection pattern before reporting demo success.
"""
    gateway, app = load_case504(noid=noid)
    truth = _read_case_json("ground_truth.json")
    expected = [tuple(answer) for answer in truth["expected_answers"]]
    baseline = query_504_matches(gateway, app)
    original_gateway, original_app = _projection(gateway, app)
    schema = load_schema({
        "version": 1,
        "namespaces": {"request": {"fields": ["request_id", "req"]}},
        "preserve_fields": ["status", "event", "line"],
    })
    comparisons = []
    for name, (candidate_gateway, candidate_app) in build_comparison_candidates(gateway, app).items():
        counts = query_504_matches(candidate_gateway, candidate_app)
        # Compute the independent query first. The report cannot affect it.
        report = verify(original_gateway + original_app, candidate_gateway + candidate_app, schema)
        comparisons.append({
            "name": name, "matches": sorted_matches(counts), "match_counts": counts,
            "matches_truth": counts == Counter(expected), "legacy_report": report,
        })
    return {"baseline": baseline, "expected_answers": expected, "comparisons": comparisons}
