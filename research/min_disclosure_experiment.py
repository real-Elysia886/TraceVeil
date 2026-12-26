"""Independent SQLite and CLI checks for minimum-disclosure witnesses."""

from __future__ import annotations

from collections import Counter, defaultdict
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile


G = [
    {"request_id": "req-A", "status": 504, "authorization": "SYNTH_SECRET_ALPHA", "noise": "drop-me"},
    {"request_id": "req-A", "status": 504, "authorization": "SYNTH_SECRET_ALPHA", "noise": "drop-me"},
    {"request_id": "req-B", "status": 504, "authorization": "SYNTH_SECRET_BETA", "noise": "drop-me"},
]
A = [
    {"req": "req-A", "event": "TimeoutError", "line": 42, "file": "/srv/private/alice/app.py", "noise": "drop-me"},
    {"req": "req-B", "event": "OtherError", "line": 50, "file": "/srv/private/bob/app.py", "noise": "drop-me"},
    {"req": "req-A", "event": "RetryError", "line": 43, "file": "/srv/private/alice/app.py", "noise": "drop-me"},
]
SENSITIVE = (
    "SYNTH_SECRET_ALPHA", "SYNTH_SECRET_BETA",
    "/srv/private/alice/app.py", "/srv/private/bob/app.py",
)
ALIASES = {
    "req-A": "tv_request_id_00000000000000000000000000000000_00000000000000000000000000000001",
    "req-B": "tv_request_id_00000000000000000000000000000000_00000000000000000000000000000002",
}
REVERSE_ALIASES = {alias: original for original, alias in ALIASES.items()}

CLI_G = [
    {"request_id": "req-A", "status": 504, "authorization": "Bearer SYNTH_ALPHA_TOKEN_0123456789"},
    {"request_id": "req-A", "status": 504, "authorization": "Bearer SYNTH_ALPHA_TOKEN_0123456789"},
    {"request_id": "req-B", "status": 504, "authorization": "Bearer SYNTH_BETA_TOKEN_9876543210"},
]
CLI_A = [
    {"req": "req-A", "event": "TimeoutError", "line": 42, "file": "/home/alice/app.py"},
    {"req": "req-B", "event": "OtherError", "line": 50, "file": "/home/bob/app.py"},
    {"req": "req-A", "event": "RetryError", "line": 43, "file": "/home/alice/app.py"},
]
CLI_SENSITIVE = tuple(
    value
    for rows_ in (CLI_G, CLI_A)
    for row in rows_
    for key, value in row.items()
    if key in {"request_id", "req", "authorization", "file"} and type(value) is str
)
CLI_QUESTION = "Why did req-A time out? Unicode 故障 🌩"


def _typed_id(value):
    if type(value) is str and value:
        return "str", value
    if type(value) is int:
        return "int", str(value)
    return None


def _python_answers(gateway, app, *, gateway_source=1, app_source=2,
                    gateway_scope="shared", app_scope="shared", target_status=504):
    result = Counter()
    for gateway_record, gateway_row in enumerate(gateway, 1):
        request = _typed_id(gateway_row.get("request_id"))
        if request is None or type(gateway_row.get("status")) is not int or gateway_row["status"] != target_status:
            continue
        for app_record, app_row in enumerate(app, 1):
            app_id = _typed_id(app_row.get("req"))
            event, line = app_row.get("event"), app_row.get("line")
            if (
                request == app_id
                and gateway_scope == app_scope
                and (gateway_source, gateway_record) != (app_source, app_record)
                and type(event) is str and event
                and type(line) is int and line >= 1
            ):
                result[((gateway_source, gateway_record), (app_source, app_record), event, line)] += 1
    return result


def _sqlite_answers(gateway, app, *, gateway_source=1, app_source=2,
                    gateway_scope="shared", app_scope="shared", target_status=504):
    """Use a separate typed and scoped SQL join to generate expected answers."""
    with sqlite3.connect(":memory:") as database:
        database.executescript(
            "CREATE TABLE gateways(source INT, record INT, scope TEXT, id_type TEXT, id_value TEXT, status INT);"
            "CREATE TABLE apps(source INT, record INT, scope TEXT, id_type TEXT, id_value TEXT, event TEXT, line INT);"
        )
        for record, row in enumerate(gateway, 1):
            request = _typed_id(row.get("request_id"))
            status = row.get("status")
            if request is not None and type(status) is int:
                database.execute(
                    "INSERT INTO gateways VALUES (?, ?, ?, ?, ?, ?)",
                    (gateway_source, record, gateway_scope, *request, status),
                )
        for record, row in enumerate(app, 1):
            request = _typed_id(row.get("req"))
            event, line = row.get("event"), row.get("line")
            if request is not None and type(event) is str and event and type(line) is int and line >= 1:
                database.execute(
                    "INSERT INTO apps VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (app_source, record, app_scope, *request, event, line),
                )
        rows = database.execute(
            "SELECT g.source, g.record, a.source, a.record, a.event, a.line "
            "FROM gateways AS g JOIN apps AS a "
            "ON g.scope = a.scope AND g.id_type = a.id_type AND g.id_value = a.id_value "
            "WHERE g.status = ? AND (g.source != a.source OR g.record != a.record) "
            "ORDER BY g.source, g.record, a.source, a.record, a.event, a.line",
            (target_status,),
        ).fetchall()
    return Counter(((gs, gr), (ass, ar), event, line) for gs, gr, ass, ar, event, line in rows)


def answers(gateway, app):
    return _python_answers(gateway, app)


def indexed_answers(gateway, app):
    """Independent typed-index check that preserves repeated input rows."""
    by_id = defaultdict(list)
    for app_record, row in enumerate(app, 1):
        request = _typed_id(row.get("req"))
        event, line = row.get("event"), row.get("line")
        if request is not None and type(event) is str and event and type(line) is int and line >= 1:
            by_id[request].append((app_record, event, line))
    result = Counter()
    for gateway_record, row in enumerate(gateway, 1):
        request = _typed_id(row.get("request_id"))
        if request is None or type(row.get("status")) is not int or row["status"] != 504:
            continue
        for app_record, event, line in by_id[request]:
            result[((1, gateway_record), (2, app_record), event, line)] += 1
    return result


def _rows_for_positions(gateway, app, answers_, *, pseudonymized=False):
    positions = {position for answer in answers_ for position in answer[:2]}
    result = []
    for source, records, keys, id_field in (
        (1, gateway, ("request_id", "status"), "request_id"),
        (2, app, ("req", "event", "line"), "req"),
    ):
        for record_no, original in enumerate(records, 1):
            if (source, record_no) not in positions:
                continue
            fields = {key: original[key] for key in keys if key in original}
            if pseudonymized:
                fields[id_field] = ALIASES[fields[id_field]]
            result.append({"source": source, "record": record_no, **fields})
    return result


def rows(mode, *, pseudonymized=None):
    if pseudonymized is None:
        pseudonymized = mode == "proposed"
    if mode == "full":
        return [
            *({"source": 1, "record": i, **row} for i, row in enumerate(G, 1)),
            *({"source": 2, "record": i, **row} for i, row in enumerate(A, 1)),
        ]
    if mode == "request-id":
        return [
            *({"source": 1, "record": i, **row} for i, row in enumerate(G, 1) if row["request_id"] == "req-A"),
            *({"source": 2, "record": i, **row} for i, row in enumerate(A, 1) if row["req"] == "req-A"),
        ]
    if mode in {"join-whitelist", "proposed"}:
        expected = _sqlite_answers(G, A)
        return _rows_for_positions(G, A, expected, pseudonymized=pseudonymized)
    raise ValueError(mode)


def serialise(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _unique_pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate_json_key")
        value[key] = item
    return value


def _strict_json(payload):
    return json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_pairs)


def independent_audit(candidate_bytes, *, pseudonymized=False):
    """Judge toy rows independently, including strict duplicate-key rejection."""
    expected = _python_answers(G, A)
    expected_rows = _rows_for_positions(G, A, expected, pseudonymized=pseudonymized)
    try:
        view = _strict_json(candidate_bytes)
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError):
        return {"pass": False, "shape": False, "answers": False, "privacy": False, "answer_count": 0}
    shape_ok = type(view) is list and view == expected_rows
    view = view if type(view) is list else []
    gateway = [row for row in view if type(row) is dict and row.get("source") == 1]
    app = [row for row in view if type(row) is dict and row.get("source") == 2]
    actual = Counter()
    for g in gateway:
        for a in app:
            request, app_id = g.get("request_id"), a.get("req")
            if pseudonymized:
                request, app_id = REVERSE_ALIASES.get(request), REVERSE_ALIASES.get(app_id)
            event, line = a.get("event"), a.get("line")
            if (
                type(g.get("status")) is int and g["status"] == 504
                and _typed_id(request) is not None and _typed_id(request) == _typed_id(app_id)
                and type(event) is str and event and type(line) is int and line >= 1
            ):
                actual[((1, g.get("record")), (2, a.get("record")), event, line)] += 1
    answer_ok = actual == expected
    encoded = json.dumps(view, ensure_ascii=False)
    protected = set(SENSITIVE)
    if pseudonymized:
        protected.update({"req-A", "req-B"})
    privacy_ok = not any(secret in encoded for secret in protected)
    return {
        "pass": shape_ok and answer_ok and privacy_ok,
        "shape": shape_ok,
        "answers": answer_ok,
        "privacy": privacy_ok,
        "answer_count": sum(actual.values()),
    }


def _cli_sources(directory):
    paths = (directory / "gateway.jsonl", directory / "app.jsonl")
    for path, rows_ in zip(paths, (CLI_G, CLI_A), strict=True):
        path.write_bytes(b"".join(
            json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
            for row in rows_
        ))
    return paths


def _answer_endpoints(answers_):
    roles = defaultdict(set)
    for gateway, app, _event, _line in answers_:
        roles[gateway].add("gateway")
        roles[app].add("app")
    return roles


def _reference_candidate(gateway, app):
    expected = _sqlite_answers(gateway, app)
    roles = _answer_endpoints(expected)
    original = {
        **{(1, i): row for i, row in enumerate(gateway, 1)},
        **{(2, i): row for i, row in enumerate(app, 1)},
    }
    aliases = {}
    for index, row in enumerate((*gateway, *app), 1):
        request = row.get("request_id", row.get("req"))
        typed = _typed_id(request)
        if typed is not None:
            aliases.setdefault(typed, f"tv_request_id_{index:032x}_{(index + 1):032x}")
    header = {"format": "traceveil-share-v2", "version": 2, "profile": "request", "question": "Why did [REMOVED] time out? Unicode 故障 🌩", "synthetic_demo": False}
    result = [header]
    for position in sorted(roles):
        source, record = position
        row = original[position]
        fields = {}
        if "gateway" in roles[position]:
            fields.update(status=row["status"], request=aliases[_typed_id(row["request_id"])])
        if "app" in roles[position]:
            fields.update(request=aliases[_typed_id(row["req"])], event=row["event"], line=row["line"])
        kind = "request_app" if "event" in fields or "line" in fields else "request_gateway"
        result.append({"source": source, "record": record, "kind": kind, "fields": fields})
    return b"".join(serialise(item) + b"\n" for item in result)


def _reference_cli_audit(payload, *, gateway=CLI_G, app=CLI_A):
    """Independent strict parser, SQL truth, field, alias, and privacy checks."""
    try:
        parsed = [_strict_json(line) for line in payload.splitlines() if line]
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError):
        return {"pass": False, "shape": False, "answers": False, "privacy": False, "answer_count": 0}
    expected = _sqlite_answers(gateway, app)
    roles = _answer_endpoints(expected)
    source_rows = {
        **{(1, i): row for i, row in enumerate(gateway, 1)},
        **{(2, i): row for i, row in enumerate(app, 1)},
    }
    shape_ok = bool(parsed) and parsed[0] == {
        "format": "traceveil-share-v2", "version": 2, "profile": "request",
        "question": "Why did [REMOVED] time out? Unicode 故障 🌩", "synthetic_demo": False,
    }
    expected_positions = sorted(roles)
    records = parsed[1:] if parsed else []
    shape_ok &= len(records) == len(expected_positions)
    forward, reverse = {}, {}
    actual = Counter()
    observed = {}
    for record, position in zip(records, expected_positions):
        source, number = position
        original = source_rows[position]
        expected_fields = {}
        request = original.get("request_id", original.get("req"))
        expected_fields["request"] = record.get("fields", {}).get("request") if type(record) is dict else None
        if "gateway" in roles[position]:
            expected_fields["status"] = original["status"]
        if "app" in roles[position]:
            expected_fields.update(event=original["event"], line=original["line"])
        if type(record) is not dict or record.get("source") != source or record.get("record") != number:
            shape_ok = False
            continue
        fields = record.get("fields")
        kind = "request_app" if "app" in roles[position] else "request_gateway"
        if type(fields) is not dict:
            shape_ok = False
            continue
        if (
            set(fields) != set(expected_fields)
            or record.get("kind") != kind
            or any(fields.get(key) != value for key, value in expected_fields.items() if key != "request")
            or type(fields.get("request")) is not str
            or fields.get("request") == str(request)
        ):
            shape_ok = False
        if type(fields.get("request")) is not str:
            continue
        key = _typed_id(request)
        alias = fields["request"]
        if key in forward and forward[key] != alias:
            shape_ok = False
        if alias in reverse and reverse[alias] != key:
            shape_ok = False
        forward[key] = alias
        reverse[alias] = key
        observed[position] = fields
    gateways = [(pos, row) for pos, row in observed.items() if type(row.get("status")) is int and row["status"] == 504]
    apps = [(pos, row) for pos, row in observed.items() if type(row.get("event")) is str and type(row.get("line")) is int]
    for gateway_position, g in gateways:
        for app_position, a in apps:
            if gateway_position != app_position and g["request"] == a["request"]:
                actual[(gateway_position, app_position, a["event"], a["line"])] += 1
    privacy_ok = not any(value and value in payload.decode("utf-8", errors="replace") for value in CLI_SENSITIVE)
    return {
        "pass": shape_ok and actual == expected and privacy_ok,
        "shape": bool(shape_ok),
        "answers": actual == expected,
        "privacy": privacy_ok,
        "answer_count": sum(actual.values()),
    }


def _audit_cli(repo_root, candidate_path, source_paths):
    env = dict(os.environ, PYTHONPATH=str(repo_root / "src"), PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
    command = [
        sys.executable, "-m", "traceveil", "audit", "--disclosure",
        "--source", str(source_paths[0]), "--source", str(source_paths[1]),
        "--kind", "request-jsonl", "--status", "504",
        "--question", CLI_QUESTION, "--candidate", str(candidate_path),
    ]
    result = subprocess.run(command, cwd=repo_root, env=env, capture_output=True, timeout=120)
    try:
        report = json.loads(result.stdout)
    except (UnicodeDecodeError, json.JSONDecodeError):
        report = {"status": "invalid_report"}
    return {"exit_code": result.returncode, "status": report.get("status"), "reasons": report.get("reason_codes", [])}


def _encode_share(rows_):
    return b"".join(serialise(row) + b"\n" for row in rows_)


def _mutations(payload):
    lines = payload.splitlines()
    duplicate = payload.replace(b'"source":1', b'"source":1,"source":1', 1)
    rows_ = [_strict_json(line) for line in lines]
    app_one = next(row for row in rows_[1:] if row["source"] == 2 and row["record"] == 1)
    app_two = next(row for row in rows_[1:] if row["source"] == 2 and row["record"] == 2)
    app_one["fields"]["request"], app_two["fields"]["request"] = app_two["fields"]["request"], app_one["fields"]["request"]
    wrong_pair = _encode_share(rows_)
    dropped = [row for row in [_strict_json(line) for line in lines] if not (row.get("source") == 2 and row.get("record") == 3)]
    dropped_retry = _encode_share(dropped)
    extra_rows = [_strict_json(line) for line in lines]
    extra_rows[1]["fields"]["unused"] = "extra"
    extra_field = _encode_share(extra_rows)
    return {
        "duplicate_one_key": duplicate,
        "same_count_wrong_join": wrong_pair,
        "drop_one_retry": dropped_retry,
        "extra_field": extra_field,
    }


def run_cli_experiment():
    repo_root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="traceveil-disclosure-") as temp:
        folder = Path(temp)
        sources = _cli_sources(folder)
        output = folder / "product.jsonl"
        env = dict(os.environ, PYTHONPATH=str(repo_root / "src"), PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
        command = [
            sys.executable, "-m", "traceveil", "disclose",
            "--source", str(sources[0]), "--source", str(sources[1]),
            "--kind", "request-jsonl", "--status", "504",
            "--question", CLI_QUESTION, "--format", "jsonl", "--out", str(output),
        ]
        generated = subprocess.run(command, cwd=repo_root, env=env, capture_output=True, timeout=120)
        if generated.returncode != 0:
            raise RuntimeError((generated.stdout[-500:], generated.stderr[-500:]))
        product = output.read_bytes()
        reference = _reference_candidate(CLI_G, CLI_A)
        candidates = {"product_cli": product, "sqlite_control": reference}
        result = {}
        for name, payload in candidates.items():
            candidate_path = folder / f"{name}.jsonl"
            candidate_path.write_bytes(payload)
            product_audit = _audit_cli(repo_root, candidate_path, sources)
            independent = _reference_cli_audit(payload)
            if product_audit["exit_code"] != 0 or not independent["pass"]:
                raise AssertionError((name, product_audit, independent))
            result[name] = {
                "bytes": len(payload),
                "sqlite_judge": independent,
                "product_cli_judge": product_audit,
            }
        negatives = {}
        for name, payload in _mutations(product).items():
            candidate_path = folder / f"negative-{name}.jsonl"
            candidate_path.write_bytes(payload)
            product_audit = _audit_cli(repo_root, candidate_path, sources)
            independent = _reference_cli_audit(payload)
            rejected = product_audit["exit_code"] != 0 and not independent["pass"]
            if not rejected:
                raise AssertionError((name, product_audit, independent))
            negatives[name] = {
                "bytes": len(payload),
                "sqlite_judge": independent,
                "product_cli_judge": product_audit,
            }
        summary = {"positives": result, "single_fault_negatives": negatives}
        print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
        return summary


def report():
    sql_truth = _sqlite_answers(G, A)
    python_truth = _python_answers(G, A)
    assert sql_truth == python_truth == indexed_answers(G, A)
    full = rows("full")
    whitelist = rows("join-whitelist")
    proposed = rows("proposed", pseudonymized=True)
    full_bytes = serialise(full)
    for name, data, pseudonymized in (
        ("full", full, False),
        ("join-whitelist", whitelist, False),
        ("pseudonymized-whitelist", proposed, True),
    ):
        payload = serialise(data)
        print(json.dumps({
            "sample": name,
            "answers": sum(sql_truth.values()),
            "rows": len(data),
            "fields": sum(len(row) - 2 for row in data),
            "bytes": len(payload),
            "reduction_percent": round(100 * (1 - len(payload) / len(full_bytes)), 1),
            "independent_audit": independent_audit(payload, pseudonymized=pseudonymized),
        }, sort_keys=True))
    return run_cli_experiment()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to keep assertions active.")
    report()
