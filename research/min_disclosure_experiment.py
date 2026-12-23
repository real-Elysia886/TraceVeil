from __future__ import annotations

import json
from collections import defaultdict
from collections import Counter
import time

# Deterministic synthetic gateway and application inputs. The repeated A rows
# are separate retry evidence and therefore remain separate query answers.
G = [
    {"request_id": "alice@example.test", "status": 504, "authorization": "Authorization: Bearer SYNTH_ALPHA_TOKEN_0123456789", "noise": "drop-me"},
    {"request_id": "alice@example.test", "status": 504, "authorization": "Authorization: Bearer SYNTH_ALPHA_TOKEN_0123456789", "noise": "drop-me"},
    {"request_id": "bob@example.test", "status": 504, "authorization": "Authorization: Bearer SYNTH_BETA_TOKEN_9876543210", "noise": "drop-me"},
]
A = [
    {"req": "alice@example.test", "event": "TimeoutError", "line": 42, "file": "/home/alice/app.py", "noise": "drop-me"},
    {"req": "bob@example.test", "event": "OtherError", "line": 50, "file": "/home/bob/app.py", "noise": "drop-me"},
    {"req": "alice@example.test", "event": "RetryError", "line": 43, "file": "/home/alice/app.py", "noise": "drop-me"},
]
SENSITIVE = (
    "alice@example.test", "bob@example.test",
    "SYNTH_ALPHA_TOKEN_0123456789", "SYNTH_BETA_TOKEN_9876543210",
    "/home/alice/", "/home/bob/",
)
ALIASES = {"alice@example.test": "tv_request_a", "bob@example.test": "tv_request_b"}
REVERSE_ALIASES = {value: key for key, value in ALIASES.items()}

def answers(gateway, app):
    out = Counter()
    for gi, g in enumerate(gateway, 1):
        if type(g.get("status")) is not int or g["status"] != 504:
            continue
        rid = g.get("request_id")
        if type(rid) not in (str, int) or rid == "":
            continue
        for ai, a in enumerate(app, 1):
            req, event, line = a.get("req"), a.get("event"), a.get("line")
            if type(req) is type(rid) and req == rid and type(event) is str and event and type(line) is int and line > 0:
                out[((1, gi), (2, ai), event, line)] += 1
    return out

def indexed_answers(gateway, app):
    """Same query using a typed request-id index, preserving bag semantics."""
    by_id = defaultdict(list)
    for ai, record in enumerate(app, 1):
        req, event, line = record.get("req"), record.get("event"), record.get("line")
        if type(req) in (str, int) and req != "" and type(event) is str and event and type(line) is int and line > 0:
            by_id[(type(req), req)].append((ai, event, line))
    result = Counter()
    for gi, record in enumerate(gateway, 1):
        rid = record.get("request_id")
        if type(record.get("status")) is int and record["status"] == 504 and type(rid) in (str, int) and rid != "":
            for ai, event, line in by_id[(type(rid), rid)]:
                result[((1, gi), (2, ai), event, line)] += 1
    return result

TRUTH = answers(G, A)

def rows(mode):
    if mode == "full":
        return [{"source": 1, "record": i, **r} for i, r in enumerate(G, 1)] + [{"source": 2, "record": i, **r} for i, r in enumerate(A, 1)]
    if mode == "request-id":
        return [{"source": 1, "record": i, **r} for i, r in enumerate(G, 1) if r["request_id"] == "alice@example.test"] + [{"source": 2, "record": i, **r} for i, r in enumerate(A, 1) if r["req"] == "alice@example.test"]
    if mode in ("join-whitelist", "proposed"):
        ends = {(pos[0], pos[1]) for pair in TRUTH for pos in pair[:2]}
        out = []
        for source, records, allowed in ((1, G, ("request_id", "status")), (2, A, ("req", "event", "line"))):
            for i, record in enumerate(records, 1):
                if (source, i) in ends:
                    fields = {k: record[k] for k in allowed}
                    if mode == "proposed":
                        id_field = "request_id" if source == 1 else "req"
                        fields[id_field] = ALIASES[fields[id_field]]
                    out.append({"source": source, "record": i, **fields})
        return out
    raise ValueError(mode)


def serialise(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()

def audit_answers_from_originals():
    """Independent oracle: compute the fixed query directly over full inputs."""
    expected = Counter()
    for gateway_record, gateway in enumerate(G, 1):
        status = gateway.get("status")
        request_id = gateway.get("request_id")
        if type(status) is not int or status != 504 or type(request_id) not in (str, int) or request_id == "":
            continue
        for app_record, app in enumerate(A, 1):
            app_id, event, line = app.get("req"), app.get("event"), app.get("line")
            if (type(app_id) is type(request_id) and app_id == request_id
                    and type(event) is str and event
                    and type(line) is int and line > 0):
                expected[((1, gateway_record), (2, app_record), event, line)] += 1
    return expected


def independent_audit(candidate_bytes, *, pseudonymized=False):
    """Audit serialized read-back bytes against independently computed truth."""
    expected = audit_answers_from_originals()
    expected_positions = {pos for answer in expected for pos in answer[:2]}
    expected_rows = []
    for source, originals, allowed in (
        (1, G, ("request_id", "status")),
        (2, A, ("req", "event", "line")),
    ):
        for record_no, original in enumerate(originals, 1):
            if (source, record_no) in expected_positions:
                fields = {key: original[key] for key in allowed if key in original}
                if pseudonymized:
                    id_field = "request_id" if source == 1 else "req"
                    fields[id_field] = ALIASES[fields[id_field]]
                expected_rows.append({"source": source, "record": record_no, **fields})
    try:
        view = json.loads(candidate_bytes)
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError):
        return {"pass": False, "shape": False, "answers": False, "privacy": False, "answer_count": 0}
    shape_ok = type(view) is list and view == expected_rows
    view = view if type(view) is list else []
    gateway = [r for r in view if type(r) is dict and r.get("source") == 1]
    app = [r for r in view if type(r) is dict and r.get("source") == 2]
    actual = Counter()
    for g in gateway:
        for a in app:
            rid, app_id = g.get("request_id"), a.get("req")
            if pseudonymized:
                rid, app_id = REVERSE_ALIASES.get(rid), REVERSE_ALIASES.get(app_id)
            event, line = a.get("event"), a.get("line")
            if (type(g.get("status")) is int and g["status"] == 504
                    and type(rid) in (str, int) and type(app_id) is type(rid) and app_id == rid
                    and type(event) is str and event and type(line) is int and line > 0):
                actual[((1, g.get("record")), (2, a.get("record")), event, line)] += 1
    answer_ok = actual == expected
    encoded = json.dumps(view, ensure_ascii=False)
    protected_values = {
        value
        for records in (G, A)
        for record in records
        for key, value in record.items()
        if key in {"authorization", "file", "request_id", "req"} and type(value) is str and value
    }
    privacy_ok = not any(secret in encoded for secret in protected_values)
    return {
        "pass": shape_ok and answer_ok and privacy_ok,
        "shape": shape_ok,
        "answers": answer_ok,
        "privacy": privacy_ok,
        "answer_count": sum(actual.values()),
    }

def report():
    print("truth_answers", len(TRUTH), sorted((str(k), n) for k, n in TRUTH.items()))
    assert indexed_answers(G, A) == TRUTH
    full_size = len(json.dumps(rows("full"), separators=(",", ":")).encode())
    for mode in ("full", "request-id", "join-whitelist", "proposed"):
        candidate = rows(mode)
        blob = serialise(candidate)
        audited = independent_audit(blob, pseudonymized=(mode == "proposed"))
        visible_answer_count = audited["answer_count"]
        # Full/request-filter include unprojected private values by construction.
        privacy = not any(secret in blob.decode() for secret in SENSITIVE)
        print(mode, "rows", len(candidate), "fields", sum(len(r) - 2 for r in candidate), "bytes", len(blob), "reduction_vs_full", round(100 * (1 - len(blob) / full_size), 1), "answers_visible", visible_answer_count, "privacy", privacy)
    good = rows("proposed")
    print("proposed_audit", independent_audit(serialise(good), pseudonymized=True))
    omitted_retry = [r for r in good if not (r["source"] == 2 and r["record"] == 3)]
    print("omitted_retry_audit", independent_audit(serialise(omitted_retry), pseudonymized=True))
    wrong_pair = [dict(r) for r in good]
    # Swap request IDs on two app rows. Total answer count remains unchanged,
    # while the physical source-to-source answer pairs differ.
    app_one = next(r for r in wrong_pair if r["source"] == 2 and r["record"] == 1)
    app_two = next(r for r in wrong_pair if r["source"] == 2 and r["record"] == 2)
    app_one["req"], app_two["req"] = app_two["req"], app_one["req"]
    wrong_audit = independent_audit(serialise(wrong_pair), pseudonymized=True)
    print("wrong_pair_same_count", wrong_audit["answer_count"], "truth_count", sum(TRUTH.values()), "audit", wrong_audit)
    extra = good + [{"source": 1, "record": 3, "request_id": "bob@example.test", "status": 200, "noise": "extra"}]
    print("extra_row_field_audit", independent_audit(serialise(extra), pseudonymized=True))
    leaked = good + [{"source": 1, "record": 3, "authorization": G[2]["authorization"]}]
    print("omitted_secret_reintroduced_audit", independent_audit(serialise(leaked), pseudonymized=True))
    missing_field = [dict(row) for row in good]
    del next(row for row in missing_field if row["source"] == 2 and row["record"] == 1)["event"]
    print("missing_required_field_audit", independent_audit(serialise(missing_field), pseudonymized=True))
    print("empty_candidate_audit", independent_audit(b"[]", pseudonymized=True))
    print("malformed_candidate_audit", independent_audit(b"[{not-json}", pseudonymized=True))
    duplicate_key = b'[{"source":1,"source":2,"record":1}]'
    print("duplicate_protocol_key_audit", independent_audit(duplicate_key, pseudonymized=True))
    typed = [{"request_id": 504, "status": 504}]
    typed_app = [{"req": "504", "event": "TimeoutError", "line": 42}]
    print("typed_id_distinction", answers(typed, typed_app))
    print("missing_field_and_no_answer", answers([{"request_id": "missing", "status": 504}], A))
    start = time.perf_counter()
    for _ in range(5000): answers(G, A)
    print("query_5000_ms", round((time.perf_counter() - start) * 1000, 2))
    start = time.perf_counter()
    for _ in range(5000): indexed_answers(G, A)
    print("indexed_query_5000_ms", round((time.perf_counter() - start) * 1000, 2))

if __name__ == "__main__":
    report()


\n