"""Truth-first pure-stdlib generator for the 3 terminal & 3 insufficient-evidence families (V2-06-02).

Generates the remaining 60 synthetic benchmark cases (6 families x 10 cases each):
Terminal families (30 cases):
  1. ``dev_term_kv`` (dev): multiline diagnostic ``status=/error=/line=`` with credentials & paths.
  2. ``val_term_ansi`` (validation): CRLF line endings, ANSI escape codes, tabs, emoji & Chinese text.
  3. ``frozen_term_mixed`` (frozen): multiline key-values with embedded connection strings & prose.
Insufficient-evidence families (30 cases):
  4. ``dev_insuff_empty`` (dev): syntactically valid JSONL with all-empty/null request IDs (review=3).
  5. ``dev_insuff_truncated`` (dev): truncated traceback missing terminal exception (review=3).
  6. ``frozen_insuff_corrupt`` (frozen): untrusted/ambiguous alignment records (review=3).

Zero imports of TraceVeil product classifiers, detectors, or verifiers.
"""

from __future__ import annotations

import json
import random
from collections.abc import Sequence
from typing import Any

from .bench_families_core import _SourceBuilder
from .bench_spec import (
    BENCH_MANIFEST_VERSION,
    BenchSpecError,
    GroundTruthCase,
    default_bench_manifest,
)

EXTRA_FAMILY_IDS: tuple[str, ...] = (
    "dev_term_kv",
    "val_term_ansi",
    "frozen_term_mixed",
    "dev_insuff_empty",
    "dev_insuff_truncated",
    "frozen_insuff_corrupt",
)

CASE_VERDICT_REASONS: dict[str, tuple[int, str, str]] = {
    # family_id -> (expected_exit_code, verdict_label, rationale)
    "dev_term_kv": (0, "pass", "supported_terminal_diagnostics_with_removable_secrets"),
    "val_term_ansi": (0, "pass", "supported_terminal_ansi_unicode_crlf_diagnostics"),
    "frozen_term_mixed": (0, "pass", "supported_terminal_multiline_diagnostics"),
    "dev_insuff_empty": (3, "review", "all_request_identifiers_empty_no_evidence"),
    "dev_insuff_truncated": (3, "review", "truncated_traceback_missing_terminal_exception"),
    "frozen_insuff_corrupt": (3, "review", "untrusted_duplicate_positions_cannot_align"),
}

_ERRORS: tuple[str, ...] = (
    "TimeoutError",
    "ConnectionRefusedError",
    "BrokenPipeError",
    "OSError",
    "RuntimeError",
)
_STATUSES: tuple[int, ...] = (504, 502, 503, 500, 429)
_CN_USERS: tuple[str, ...] = ("张伟", "李娜", "王磊", "陈晨", "赵敏")


def _gen_term_kv(index: int, rng: random.Random, seed: int) -> GroundTruthCase:
    status = _STATUSES[index % len(_STATUSES)]
    err = _ERRORS[index % len(_ERRORS)]
    line_no = 20 + index * 4
    tok = f"SYNTH_TERM_KEY_{index:02d}_{rng.randrange(1000, 9999)}"
    host = f"edge-{index:02d}.shop.example"

    b = _SourceBuilder(1)
    b.text(f"status={status} error={err} line={line_no}\n")
    b.text("authorization=")
    b.marked(tok, "credential")
    b.text(" host=")
    b.marked(host, "host")
    b.text("\n")

    txt, spans = b.build()
    return GroundTruthCase(
        case_id=f"dev_term_kv_{index + 1:03d}",
        family_id="dev_term_kv",
        split="dev",
        category="terminal",
        version=BENCH_MANIFEST_VERSION,
        seed=seed,
        sources=(txt,),
        sensitive_spans=tuple(spans),
        preserved_fields=("status", "error", "line"),
        applicable_queries=("terminal_diag",),
        expected_answers=((status, err, line_no),),
        expected_exit_code=0,
        synthetic=True,
    )


def _gen_term_ansi(index: int, rng: random.Random, seed: int) -> GroundTruthCase:
    status = _STATUSES[(index + 1) % len(_STATUSES)]
    err = _ERRORS[(index + 1) % len(_ERRORS)]
    line_no = 35 + index * 3
    cn_user = _CN_USERS[index % len(_CN_USERS)]
    pwd = f"SYNTH_ANSI_PWD_{index:02d}_{rng.randrange(100, 999)}"
    path_pref = f"C:\\Users\\{cn_user}\\shop\\"

    # Mix ANSI color escapes, tabs, emoji, Chinese text, and CRLF newlines.
    b = _SourceBuilder(1)
    b.text(f"\x1b[31mERROR\x1b[0m\t合成告警🙂\tstatus={status} error={err} line={line_no}\r\n")
    b.text("path=")
    b.marked(path_pref, "path_prefix")
    b.marked("client.py", "filename")
    b.text("\tpassword=")
    b.marked(pwd, "credential")
    b.text("\r\n")

    txt, spans = b.build()
    return GroundTruthCase(
        case_id=f"val_term_ansi_{index + 1:03d}",
        family_id="val_term_ansi",
        split="validation",
        category="terminal",
        version=BENCH_MANIFEST_VERSION,
        seed=seed,
        sources=(txt,),
        sensitive_spans=tuple(spans),
        preserved_fields=("status", "error", "line"),
        applicable_queries=("terminal_diag",),
        expected_answers=((status, err, line_no),),
        expected_exit_code=0,
        synthetic=True,
    )


def _gen_term_mixed(index: int, rng: random.Random, seed: int) -> GroundTruthCase:
    status = _STATUSES[(index + 2) % len(_STATUSES)]
    err = _ERRORS[(index + 2) % len(_ERRORS)]
    line_no = 55 + index * 2
    dsn = f"postgresql://demo_ops:SYNTH_DSN_{index:02d}_{rng.randrange(100,999)}@db-{index:02d}.internal:5432/app"

    b = _SourceBuilder(1)
    b.text(f"status={status} error={err} line={line_no}\n")
    b.text("dsn=")
    b.marked(dsn, "connection_string")
    b.text("\n")

    txt, spans = b.build()
    return GroundTruthCase(
        case_id=f"frozen_term_mixed_{index + 1:03d}",
        family_id="frozen_term_mixed",
        split="frozen",
        category="terminal",
        version=BENCH_MANIFEST_VERSION,
        seed=seed,
        sources=(txt,),
        sensitive_spans=tuple(spans),
        preserved_fields=("status", "error", "line"),
        applicable_queries=("terminal_diag",),
        expected_answers=((status, err, line_no),),
        expected_exit_code=0,
        synthetic=True,
    )


def _gen_insuff_empty(index: int, rng: random.Random, seed: int) -> GroundTruthCase:
    # Syntactically valid JSONL, but all request identifiers are null or empty -> review (3).
    cred = f"SYNTH_EMPTY_CRED_{index:02d}_{rng.randrange(100, 999)}"
    gw = _SourceBuilder(1)
    gw.text('{"request_id":null,"status":504,"authorization":"')
    gw.marked(cred, "credential")
    gw.text('"}\n{"request_id":"","status":200}\n')

    app = _SourceBuilder(2)
    app.text(f'{{"req":null,"event":"TimeoutError","line":{40 + index}}}\n')
    app.text(f'{{"req":"","event":"RetryOK","line":{80 + index}}}\n')

    t1, s1 = gw.build()
    t2, s2 = app.build()
    return GroundTruthCase(
        case_id=f"dev_insuff_empty_{index + 1:03d}",
        family_id="dev_insuff_empty",
        split="dev",
        category="insufficient_evidence",
        version=BENCH_MANIFEST_VERSION,
        seed=seed,
        sources=(t1, t2),
        sensitive_spans=tuple(s1 + s2),
        preserved_fields=("status", "event", "line"),
        applicable_queries=(),
        expected_answers=(("review", "all_request_identifiers_empty_no_evidence"),),
        expected_exit_code=3,
        synthetic=True,
    )


def _gen_insuff_truncated(index: int, rng: random.Random, seed: int) -> GroundTruthCase:
    # Truncated Python traceback with frame(s) but missing terminal exception -> review (3).
    user = f"demo_trunc_{index:02d}"
    pref = f"/home/{user}/app/"
    b = _SourceBuilder(1)
    b.text('Traceback (most recent call last):\n  File "')
    b.marked(pref, "path_prefix")
    b.marked("worker.py", "filename")
    b.text(f'", line {15 + index}, in run_job\n')
    b.text("    execute_step()\n")
    # Deliberately truncated before terminal exception line.

    txt, spans = b.build()
    return GroundTruthCase(
        case_id=f"dev_insuff_truncated_{index + 1:03d}",
        family_id="dev_insuff_truncated",
        split="dev",
        category="insufficient_evidence",
        version=BENCH_MANIFEST_VERSION,
        seed=seed,
        sources=(txt,),
        sensitive_spans=tuple(spans),
        preserved_fields=("line",),
        applicable_queries=(),
        expected_answers=(("review", "truncated_traceback_missing_terminal_exception"),),
        expected_exit_code=3,
        synthetic=True,
    )


def _gen_insuff_corrupt(index: int, rng: random.Random, seed: int) -> GroundTruthCase:
    # Frozen insufficient-evidence case: ambiguous/untrusted positional correlation -> review (3).
    tok = f"SYNTH_UNTRUSTED_{index:02d}_{rng.randrange(100, 999)}"
    b = _SourceBuilder(1)
    b.text('{"id":"SAME_ID","status":504,"authorization":"')
    b.marked(tok, "credential")
    b.text('"}\n{"id":"SAME_ID","status":200}\n')

    txt, spans = b.build()
    return GroundTruthCase(
        case_id=f"frozen_insuff_corrupt_{index + 1:03d}",
        family_id="frozen_insuff_corrupt",
        split="frozen",
        category="insufficient_evidence",
        version=BENCH_MANIFEST_VERSION,
        seed=seed,
        sources=(txt,),
        sensitive_spans=tuple(spans),
        preserved_fields=("status",),
        applicable_queries=(),
        expected_answers=(("review", "untrusted_duplicate_positions_cannot_align"),),
        expected_exit_code=3,
        synthetic=True,
    )


_EXTRA_GENERATORS = {
    "dev_term_kv": _gen_term_kv,
    "val_term_ansi": _gen_term_ansi,
    "frozen_term_mixed": _gen_term_mixed,
    "dev_insuff_empty": _gen_insuff_empty,
    "dev_insuff_truncated": _gen_insuff_truncated,
    "frozen_insuff_corrupt": _gen_insuff_corrupt,
}


def generate_terminal_and_insufficient_families(
    *,
    seed: int = 20261216,
    splits: Sequence[str] | None = None,
) -> tuple[GroundTruthCase, ...]:
    """Deterministically generate all 60 terminal & insufficient-evidence cases (6 families x 10)."""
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
    for family_id in EXTRA_FAMILY_IDS:
        spec = fam_specs[family_id]
        if spec.split not in selected_splits:
            continue
        gen_fn = _EXTRA_GENERATORS[family_id]
        fam_rng = random.Random(f"{seed}:{family_id}:{spec.seed}")
        for idx in range(spec.case_count):
            case_seed = fam_rng.randrange(1, 10**9)
            cases.append(gen_fn(idx, random.Random(case_seed), case_seed))
    return tuple(cases)


def oracle_jsonl_evidence_verdict(raw_lines: str) -> tuple[int, str]:
    """Independent stdlib oracle distinguishing empty-ID review (3) from corrupt JSON error (2)."""
    lines = [ln for ln in raw_lines.splitlines() if ln.strip()]
    if not lines:
        return 3, "empty_input"
    non_empty_ids = 0
    for line in lines:
        try:
            obj = json.loads(line)
        except ValueError:
            return 2, "invalid_json"
        if type(obj) is not dict:
            return 2, "record_not_object"
        req = obj.get("request_id", obj.get("req"))
        if type(req) in (str, int) and req != "":
            non_empty_ids += 1
    if non_empty_ids == 0:
        return 3, "no_request_id_evidence"
    return 0, "has_request_id_evidence"
