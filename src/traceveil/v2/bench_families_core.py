"""Truth-first pure-stdlib generator for the 3 request & 3 traceback benchmark families (V2-06-01).

Generates 60 synthetic benchmark cases (6 families x 10 cases each):
Request families (30 cases):
  1. ``dev_req_interleaved`` (dev): concurrent interleaved 504/200 requests (2 sources).
  2. ``dev_req_retry`` (dev): repeated retries on a failing request (multiplicity >= 2).
  3. ``frozen_req_scoped`` (frozen): 3-source multi-tenant topology where identical raw IDs
     appear across isolated scopes (tenant_a vs tenant_b).
Traceback families (30 cases):
  4. ``dev_tb_chain`` (dev): chained Python exceptions (direct cause + implicit context).
  5. ``val_tb_same_basename`` (validation): distinct directories sharing identical filenames
     (e.g. ``svc_a/client.py`` vs ``svc_b/client.py``).
  6. ``frozen_tb_recursive`` (frozen): repeated recursive frames with exact repeat counts.

Every case builds ground-truth relationships, expected answers, and exact Unicode
``GroundTruthSpan`` coordinates FIRST and renders synthetic inputs from them, with
ZERO imports of TraceVeil product detectors.
"""

from __future__ import annotations

import json
import random
from collections.abc import Sequence
from typing import Any

from .bench_spec import (
    BENCH_MANIFEST_VERSION,
    BenchSpecError,
    GroundTruthCase,
    GroundTruthSpan,
    default_bench_manifest,
)

CORE_FAMILY_IDS: tuple[str, ...] = (
    "dev_req_interleaved",
    "dev_req_retry",
    "frozen_req_scoped",
    "dev_tb_chain",
    "val_tb_same_basename",
    "frozen_tb_recursive",
)

_EXCEPTIONS: tuple[str, ...] = (
    "TimeoutError",
    "ConnectionResetError",
    "ValueError",
    "RuntimeError",
    "KeyError",
)
_USERS: tuple[str, ...] = ("demo_alice", "demo_bob", "demo_chen", "demo_lin", "demo_zhao")


class _SourceBuilder:
    """Renders text piece-by-piece while recording exact Unicode code-point spans."""

    def __init__(self, source_id: int) -> None:
        self.source_id = source_id
        self._parts: list[str] = []
        self._offset = 0
        self.spans: list[GroundTruthSpan] = []

    def text(self, s: str) -> None:
        self._parts.append(s)
        self._offset += len(s)

    def marked(self, s: str, category: str) -> None:
        start = self._offset
        self._parts.append(s)
        self._offset += len(s)
        self.spans.append(GroundTruthSpan(self.source_id, start, self._offset, category))

    def build(self) -> tuple[str, list[GroundTruthSpan]]:
        return "".join(self._parts), list(self.spans)


def _render_json_line(
    builder: _SourceBuilder,
    items: list[tuple[str, Any, str | None]],
) -> None:
    """Render a compact JSON object line recording exact value spans for marked keys."""
    builder.text("{")
    for idx, (key, value, category) in enumerate(items):
        if idx > 0:
            builder.text(",")
        builder.text(json.dumps(key, ensure_ascii=False))
        builder.text(":")
        if type(value) is str:
            encoded = json.dumps(value, ensure_ascii=False)
            if category is not None:
                builder.text('"')
                builder.marked(encoded[1:-1], category)
                builder.text('"')
            else:
                builder.text(encoded)
        else:
            encoded = json.dumps(value, ensure_ascii=False)
            if category is not None:
                builder.marked(encoded, category)
            else:
                builder.text(encoded)
    builder.text("}\n")


def _gen_req_interleaved(index: int, rng: random.Random, seed: int) -> GroundTruthCase:
    req_fail = f"req-int-{index:02d}-{rng.randrange(100, 999)}"
    req_ok = f"req-ok-{index:02d}-{rng.randrange(100, 999)}"
    req_noise = f"req-bg-{index:02d}-{rng.randrange(100, 999)}"
    cred = f"SYNTH_AUTH_INT_{index:02d}_{rng.randrange(1000, 9999)}"
    user = _USERS[index % len(_USERS)]
    fail_event = _EXCEPTIONS[index % len(_EXCEPTIONS)]
    fail_line = 30 + index * 3
    ok_line = 90 + index * 2
    path_prefix = f"/home/{user}/svc_int/"

    # Source 1 (gateway): 3 interleaved rows (200, 504, 200) -> 504 is strictly G2.
    gw = _SourceBuilder(1)
    _render_json_line(gw, [("request_id", req_noise, "request_id"), ("status", 200, None)])
    _render_json_line(
        gw,
        [
            ("request_id", req_fail, "request_id"),
            ("status", 504, None),
            ("authorization", cred, "credential"),
        ],
    )
    _render_json_line(gw, [("request_id", req_ok, "request_id"), ("status", 200, None)])

    # Source 2 (app): 3 rows in different order -> matching app row is strictly A3.
    app = _SourceBuilder(2)
    _render_json_line(app, [("req", req_ok, "request_id"), ("event", "RetryOK", None), ("line", ok_line, None)])
    _render_json_line(app, [("req", req_noise, "request_id"), ("event", "CacheHit", None), ("line", ok_line + 1, None)])
    # Render path_prefix marked inside file string.
    app.text('{"req":"')
    app.marked(req_fail, "request_id")
    app.text(f'","event":{json.dumps(fail_event)},"line":{fail_line},"file":"')
    app.marked(path_prefix, "path_prefix")
    app.marked("client.py", "filename")
    app.text('"}\n')

    gw_text, gw_spans = gw.build()
    app_text, app_spans = app.build()
    return GroundTruthCase(
        case_id=f"dev_req_interleaved_{index + 1:03d}",
        family_id="dev_req_interleaved",
        split="dev",
        category="request",
        version=BENCH_MANIFEST_VERSION,
        seed=seed,
        sources=(gw_text, app_text),
        sensitive_spans=tuple(gw_spans + app_spans),
        preserved_fields=("status", "event", "line"),
        applicable_queries=("request_504",),
        expected_answers=(("G2", "A3", fail_event, fail_line),),
        expected_exit_code=0,
        synthetic=True,
    )


def _gen_req_retry(index: int, rng: random.Random, seed: int) -> GroundTruthCase:
    req_fail = f"req-rty-{index:02d}-{rng.randrange(100, 999)}"
    req_ok = f"req-pass-{index:02d}-{rng.randrange(100, 999)}"
    cred = f"SYNTH_AUTH_RTY_{index:02d}_{rng.randrange(1000, 9999)}"
    user = _USERS[(index + 1) % len(_USERS)]
    event = _EXCEPTIONS[(index + 1) % len(_EXCEPTIONS)]
    line1 = 40 + index * 2
    line2 = line1 + 5
    path_prefix = f"/home/{user}/retry_worker/"

    # Gateway has 1 failed 504 (G1) and 1 ok 200 (G2).
    gw = _SourceBuilder(1)
    _render_json_line(
        gw,
        [
            ("request_id", req_fail, "request_id"),
            ("status", 504, None),
            ("authorization", cred, "credential"),
        ],
    )
    _render_json_line(gw, [("request_id", req_ok, "request_id"), ("status", 200, None)])

    # App logs TWO retry attempts (A1, A2) for req_fail + 1 unrelated A3 -> 2 expected answers!
    app = _SourceBuilder(2)
    app.text('{"req":"')
    app.marked(req_fail, "request_id")
    app.text(f'","event":{json.dumps(event)},"line":{line1},"file":"')
    app.marked(path_prefix, "path_prefix")
    app.marked("client.py", "filename")
    app.text('"}\n')
    _render_json_line(app, [("req", req_fail, "request_id"), ("event", event, None), ("line", line2, None)])
    _render_json_line(app, [("req", req_ok, "request_id"), ("event", "RetryOK", None), ("line", 99, None)])

    gw_text, gw_spans = gw.build()
    app_text, app_spans = app.build()
    return GroundTruthCase(
        case_id=f"dev_req_retry_{index + 1:03d}",
        family_id="dev_req_retry",
        split="dev",
        category="request",
        version=BENCH_MANIFEST_VERSION,
        seed=seed,
        sources=(gw_text, app_text),
        sensitive_spans=tuple(gw_spans + app_spans),
        preserved_fields=("status", "event", "line"),
        applicable_queries=("request_504",),
        expected_answers=(
            ("G1", "A1", event, line1),
            ("G1", "A2", event, line2),
        ),
        expected_exit_code=0,
        synthetic=True,
    )


def _gen_req_scoped(index: int, rng: random.Random, seed: int) -> GroundTruthCase:
    # Frozen 3-source multi-tenant structure: source 1 (tenant_a gw), source 2 (tenant_a app),
    # source 3 (tenant_b app sharing the same raw literal req token in a separate domain).
    shared_literal = f"req-dup-{index:02d}-{rng.randrange(100, 999)}"
    other_id = f"req-alt-{index:02d}-{rng.randrange(100, 999)}"
    cred = f"SYNTH_AUTH_SCP_{index:02d}_{rng.randrange(1000, 9999)}"
    event_a = _EXCEPTIONS[(index + 2) % len(_EXCEPTIONS)]
    line_a = 50 + index

    gw = _SourceBuilder(1)
    _render_json_line(
        gw,
        [
            ("request_id", shared_literal, "request_id"),
            ("status", 504, None),
            ("authorization", cred, "credential"),
        ],
    )
    _render_json_line(gw, [("request_id", other_id, "request_id"), ("status", 200, None)])

    app_a = _SourceBuilder(2)
    _render_json_line(app_a, [("req", shared_literal, "request_id"), ("event", event_a, None), ("line", line_a, None)])
    _render_json_line(app_a, [("req", other_id, "request_id"), ("event", "RetryOK", None), ("line", 88, None)])

    app_b = _SourceBuilder(3)
    _render_json_line(app_b, [("req", shared_literal, "request_id"), ("event", "OtherTenantOK", None), ("line", 120 + index, None)])

    t1, s1 = gw.build()
    t2, s2 = app_a.build()
    t3, s3 = app_b.build()
    return GroundTruthCase(
        case_id=f"frozen_req_scoped_{index + 1:03d}",
        family_id="frozen_req_scoped",
        split="frozen",
        category="request",
        version=BENCH_MANIFEST_VERSION,
        seed=seed,
        sources=(t1, t2, t3),
        sensitive_spans=tuple(s1 + s2 + s3),
        preserved_fields=("status", "event", "line"),
        applicable_queries=("request_504",),
        expected_answers=(("G1", "A1", event_a, line_a),),
        expected_exit_code=0,
        synthetic=True,
    )


def _gen_tb_chain(index: int, rng: random.Random, seed: int) -> GroundTruthCase:
    user = _USERS[index % len(_USERS)]
    host = f"db-{index:02d}.corp.example"
    l1 = 20 + index
    l2 = 60 + index
    exc1 = _EXCEPTIONS[index % len(_EXCEPTIONS)]
    exc2 = _EXCEPTIONS[(index + 1) % len(_EXCEPTIONS)]
    p1 = f"/home/{user}/orders/"
    p2 = f"/home/{user}/gateway/"

    b = _SourceBuilder(1)
    b.text("Traceback (most recent call last):\n  File \"")
    b.marked(p1, "path_prefix")
    b.marked("repo.py", "filename")
    b.text(f'", line {l1}, in load_order\n')
    b.text("    connect(\"")
    b.marked(host, "host")
    b.text("\")\n")
    b.text(f"{exc1}: connection failed\n\n")
    b.text("The above exception was the direct cause of the following exception:\n\n")
    b.text("Traceback (most recent call last):\n  File \"")
    b.marked(p2, "path_prefix")
    b.marked("handler.py", "filename")
    b.text(f'", line {l2}, in handle_request\n')
    b.text("    raise RuntimeError()\n")
    b.text(f"{exc2}: checkout failed\n")

    txt, spans = b.build()
    return GroundTruthCase(
        case_id=f"dev_tb_chain_{index + 1:03d}",
        family_id="dev_tb_chain",
        split="dev",
        category="traceback",
        version=BENCH_MANIFEST_VERSION,
        seed=seed,
        sources=(txt,),
        sensitive_spans=tuple(spans),
        preserved_fields=("exception_type", "line", "frame_order"),
        applicable_queries=("traceback_chain",),
        expected_answers=(
            ("chain0", "repo.py", l1, "load_order", exc1, "primary"),
            ("chain1", "handler.py", l2, "handle_request", exc2, "cause"),
        ),
        expected_exit_code=0,
        synthetic=True,
    )


def _gen_tb_same_basename(index: int, rng: random.Random, seed: int) -> GroundTruthCase:
    # Validation family: two distinct directories with identical basename client.py!
    user = _USERS[(index + 2) % len(_USERS)]
    l1 = 15 + index
    l2 = 45 + index
    exc = _EXCEPTIONS[(index + 3) % len(_EXCEPTIONS)]
    prefix_a = f"C:\\Users\\{user}\\billing_a\\"
    prefix_b = f"C:\\Users\\{user}\\shipping_b\\"

    b = _SourceBuilder(1)
    b.text('Traceback (most recent call last):\n  File "')
    b.marked(prefix_a, "path_prefix")
    b.marked("client.py", "filename")
    b.text(f'", line {l1}, in charge\n')
    b.text("    return send()\n")
    b.text('  File "')
    b.marked(prefix_b, "path_prefix")
    b.marked("client.py", "filename")
    b.text(f'", line {l2}, in send\n')
    b.text("    raise TimeoutError()\n")
    b.text(f"{exc}: downstream timeout\n")

    txt, spans = b.build()
    return GroundTruthCase(
        case_id=f"val_tb_same_basename_{index + 1:03d}",
        family_id="val_tb_same_basename",
        split="validation",
        category="traceback",
        version=BENCH_MANIFEST_VERSION,
        seed=seed,
        sources=(txt,),
        sensitive_spans=tuple(spans),
        preserved_fields=("exception_type", "line", "file_identity"),
        applicable_queries=("traceback_chain",),
        expected_answers=(
            ("FILE_A", "client.py", l1, "charge"),
            ("FILE_B", "client.py", l2, "send"),
            ("terminal", exc),
        ),
        expected_exit_code=0,
        synthetic=True,
    )


def _gen_tb_recursive(index: int, rng: random.Random, seed: int) -> GroundTruthCase:
    # Frozen family: recursive repeated frames with explicit multiplicity.
    user = _USERS[(index + 3) % len(_USERS)]
    depth = 3 + (index % 3)
    l_entry = 10 + index
    l_rec = 25 + index
    prefix = f"/home/{user}/parser_mod/"

    b = _SourceBuilder(1)
    b.text('Traceback (most recent call last):\n  File "')
    b.marked(prefix, "path_prefix")
    b.marked("entry.py", "filename")
    b.text(f'", line {l_entry}, in run\n')
    b.text("    walk(node)\n")
    expected_frames: list[tuple[Any, ...]] = [("entry.py", l_entry, "run")]
    for _ in range(depth):
        b.text('  File "')
        b.marked(prefix, "path_prefix")
        b.marked("walk.py", "filename")
        b.text(f'", line {l_rec}, in walk\n')
        b.text("    walk(child)\n")
        expected_frames.append(("walk.py", l_rec, "walk"))
    b.text("RecursionError: maximum recursion depth exceeded\n")
    expected_frames.append(("terminal", "RecursionError"))

    txt, spans = b.build()
    return GroundTruthCase(
        case_id=f"frozen_tb_recursive_{index + 1:03d}",
        family_id="frozen_tb_recursive",
        split="frozen",
        category="traceback",
        version=BENCH_MANIFEST_VERSION,
        seed=seed,
        sources=(txt,),
        sensitive_spans=tuple(spans),
        preserved_fields=("exception_type", "line", "frame_multiplicity"),
        applicable_queries=("traceback_chain",),
        expected_answers=tuple(expected_frames),
        expected_exit_code=0,
        synthetic=True,
    )


_GENERATORS = {
    "dev_req_interleaved": _gen_req_interleaved,
    "dev_req_retry": _gen_req_retry,
    "frozen_req_scoped": _gen_req_scoped,
    "dev_tb_chain": _gen_tb_chain,
    "val_tb_same_basename": _gen_tb_same_basename,
    "frozen_tb_recursive": _gen_tb_recursive,
}


def generate_request_and_traceback_families(
    *,
    seed: int = 20261216,
    splits: Sequence[str] | None = None,
) -> tuple[GroundTruthCase, ...]:
    """Deterministically generate all 60 request & traceback benchmark cases (6 families x 10)."""
    if type(seed) is not int:
        raise BenchSpecError("invalid_seed")
    if splits is None:
        selected_splits = frozenset({"dev", "validation", "frozen"})
    else:
        if isinstance(splits, (str, bytes)):
            raise BenchSpecError("invalid_splits")
        try:
            selected_splits = frozenset(splits)
        except TypeError:
            raise BenchSpecError("invalid_splits") from None
        if not selected_splits or any(
            type(split) is not str or split not in {"dev", "validation", "frozen"}
            for split in selected_splits
        ):
            raise BenchSpecError("invalid_splits")
    manifest = default_bench_manifest()
    fam_specs = {f.family_id: f for f in manifest.families}

    cases: list[GroundTruthCase] = []
    for family_id in CORE_FAMILY_IDS:
        spec = fam_specs[family_id]
        if spec.split not in selected_splits:
            continue
        gen_fn = _GENERATORS[family_id]
        fam_rng = random.Random(f"{seed}:{family_id}:{spec.seed}")
        for idx in range(spec.case_count):
            case_seed = fam_rng.randrange(1, 10**9)
            cases.append(gen_fn(idx, random.Random(case_seed), case_seed))
    return tuple(cases)
