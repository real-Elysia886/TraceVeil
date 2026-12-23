"""Expanded synthetic credential regression suite (>=1,000 checkpoints) (V2-06-03).

Design invariants:
- Generates >= 1,000 independent synthetic credential checkpoints using
  obviously invalid markers (``SYNTH_INVALID_MARKER_*``) spanning multiline PEM,
  repeated occurrences, nested structures/connection strings, adjacent
  punctuation, user questions/titles, and failure/review/error paths.
- Separately tracks completable secret cases and clean controls so a reject-all
  implementation can never be scored as passing.
- Checks every output channel (approved snapshot bytes/text and public diagnostic
  report JSON) and never echoes any synthetic test marker into summaries.
"""

from __future__ import annotations

import contextlib
from collections.abc import Callable
from dataclasses import dataclass, field
import io
import json
import re
from typing import Any, Sequence

from traceveil.v2.contracts import EnvelopeFormat, InputKind, Source
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.service import PrepareOutcome, prepare_candidate

MARKER_PREFIX = "SYNTH_INVALID_MARKER_"


@dataclass(frozen=True, slots=True)
class SecretRegressionCase:
    """One synthetic credential or clean-control regression case."""

    case_id: str
    context: str  # "jsonl_keys" | "repeated" | "multiline_pem" | "nested_conn" | "adjacent_punct" | "title_question" | "failure_path" | "clean_control"
    sources: tuple[Source, ...]
    question: str
    markers: tuple[str, ...] = field(repr=False)
    completable: bool
    is_clean_control: bool
    expected_exit_codes: tuple[int, ...]
    allowed_basenames: tuple[str, ...] = ()
    envelope_format: EnvelopeFormat = EnvelopeFormat.MARKDOWN


@dataclass(frozen=True, slots=True)
class SecretRegressionReport:
    """Public-safe aggregate report (guaranteed free of synthetic test markers)."""

    passed: bool
    total_cases: int
    total_checkpoints: int
    total_occurrences: int
    duplicate_occurrences: int
    missing_checkpoint_markers: int
    completable_secret_cases: int
    completable_secret_passed: int
    clean_control_cases: int
    clean_control_passed: int
    failure_path_cases: int
    exit_counts: dict[str, int]
    result_counts: dict[str, int]
    exported_cases: int
    exported_checkpoints: int
    exported_leaked_checkpoints: int
    exported_residual_rate: float | None
    context_counts: dict[str, int]
    leaked_cases: int
    leaked_checkpoints: int
    leaked_channels: tuple[str, ...]
    runner_exception_cases: int
    duplicate_checkpoint_markers: int
    unexpected_exit_cases: int
    failure_reasons: tuple[str, ...]

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "total_cases": self.total_cases,
            "total_checkpoints": self.total_checkpoints,
            "total_occurrences": self.total_occurrences,
            "duplicate_occurrences": self.duplicate_occurrences,
            "missing_checkpoint_markers": self.missing_checkpoint_markers,
            "completable_secret_cases": self.completable_secret_cases,
            "completable_secret_passed": self.completable_secret_passed,
            "clean_control_cases": self.clean_control_cases,
            "clean_control_passed": self.clean_control_passed,
            "failure_path_cases": self.failure_path_cases,
            "exit_counts": dict(self.exit_counts),
            "result_counts": dict(self.result_counts),
            "exported_cases": self.exported_cases,
            "exported_checkpoints": self.exported_checkpoints,
            "exported_leaked_checkpoints": self.exported_leaked_checkpoints,
            "exported_residual_rate": self.exported_residual_rate,
            "context_counts": dict(self.context_counts),
            "leaked_cases": self.leaked_cases,
            "leaked_checkpoints": self.leaked_checkpoints,
            "leaked_channels": list(self.leaked_channels),
            "runner_exception_cases": self.runner_exception_cases,
            "duplicate_checkpoint_markers": self.duplicate_checkpoint_markers,
            "unexpected_exit_cases": self.unexpected_exit_cases,
            "failure_reasons": list(self.failure_reasons),
        }


def _mk_marker(tag: str, idx: int) -> str:
    return f"{MARKER_PREFIX}{tag}_{idx:05d}_NOTREAL"


def _marker_forms(marker: str) -> tuple[str, ...]:
    fully_escaped = "".join(f"\\u{ord(char):04x}" for char in marker)
    return marker, fully_escaped, fully_escaped.upper().replace("\\U", "\\u")


def _marker_pattern(marker: str) -> re.Pattern[str]:
    variants: list[str] = []
    for char in marker:
        codepoint = ord(char)
        forms = [re.escape(char)]
        if codepoint <= 0xFFFF:
            forms.append(rf"\\u{codepoint:04x}")
        if codepoint <= 0xFF:
            forms.append(rf"\\x{codepoint:02x}")
        variants.append("(?:" + "|".join(forms) + ")")
    return re.compile("".join(variants), re.IGNORECASE)


def build_synthetic_secret_regression_cases(
    *,
    min_checkpoints: int = 1000,
) -> tuple[SecretRegressionCase, ...]:
    """Deterministically build >= 1,000 synthetic credential checkpoints + clean controls."""
    cases: list[SecretRegressionCase] = []
    cp_idx = 0

    def next_marker(tag: str) -> str:
        nonlocal cp_idx
        cp_idx += 1
        return _mk_marker(tag, cp_idx)

    # 1. Request JSONL secret keys & auth headers (30 cases x 8 checkpoints = 240 checkpoints; completable -> 0).
    for i in range(1, 31):
        m_auth = next_marker("AUTH")
        m_api = next_marker("APIKEY")
        m_tok = next_marker("TOKEN")
        m_pwd = next_marker("PASS")
        m_ck = next_marker("COOKIE")
        m_sec = next_marker("SECRET")
        m_auth2 = next_marker("AUTH2")
        m_api2 = next_marker("API2")
        gw = (
            json.dumps(
                {
                    "request_id": f"req-k-{i}-1",
                    "status": 504,
                    "authorization": f"Bearer {m_auth}",
                    "api_key": m_api,
                    "token": m_tok,
                    "cookie": f"sid={m_ck}",
                }
            )
            + "\n"
            + json.dumps(
                {
                    "request_id": f"req-k-{i}-2",
                    "status": 200,
                    "authorization": f"Bearer {m_auth2}",
                    "secret": m_sec,
                }
            )
            + "\n"
        )
        app = (
            json.dumps(
                {
                    "req": f"req-k-{i}-1",
                    "event": "TimeoutError",
                    "line": 42,
                    "password": m_pwd,
                    "api_key": m_api2,
                    "file": "/home/synth_user/app/client.py",
                }
            )
            + "\n"
            + json.dumps({"req": f"req-k-{i}-2", "event": "RetryOK", "line": 88})
            + "\n"
        )
        sources = read_sources(
            [
                paste_input(gw, declared_kind=InputKind.REQUEST_JSONL),
                paste_input(app, declared_kind=InputKind.REQUEST_JSONL),
            ]
        )
        cases.append(
            SecretRegressionCase(
                case_id=f"sec-jsonl-{i:03d}",
                context="jsonl_keys",
                sources=sources,
                question=f"Why did req-k-{i}-1 return 504?",
                markers=(m_auth, m_api, m_tok, m_pwd, m_ck, m_sec, m_auth2, m_api2),
                completable=True,
                is_clean_control=False,
                expected_exit_codes=(0,),
                allowed_basenames=("client.py",),
                envelope_format=EnvelopeFormat.MARKDOWN if i % 2 else EnvelopeFormat.JSONL,
            )
        )

    # 2. Repeated markers across multiple sources + question/title (25 cases x 8 checkpoints = 200 checkpoints; completable -> 0).
    for i in range(1, 26):
        ms = tuple(next_marker("REP") for _ in range(8))
        gw = (
            json.dumps(
                {
                    "request_id": f"req-r-{i}-1",
                    "status": 504,
                    "authorization": f"Bearer {ms[0]}",
                    "token": ms[1],
                    "api_key": ms[2],
                    "secret": ms[3],
                }
            )
            + "\n"
            + json.dumps(
                {
                    "request_id": f"req-r-{i}-2",
                    "status": 200,
                    "authorization": f"Bearer {ms[0]}",
                    "password": ms[4],
                }
            )
            + "\n"
        )
        app = (
            json.dumps(
                {
                    "req": f"req-r-{i}-1",
                    "event": "TimeoutError",
                    "line": 42,
                    "token": ms[1],
                    "cookie": f"session={ms[5]}",
                    "secret": ms[6],
                    "password": ms[7],
                }
            )
            + "\n"
            + json.dumps({"req": f"req-r-{i}-2", "event": "RetryOK", "line": 88})
            + "\n"
        )
        sources = read_sources(
            [
                paste_input(gw, declared_kind=InputKind.REQUEST_JSONL),
                paste_input(app, declared_kind=InputKind.REQUEST_JSONL),
            ]
        )
        cases.append(
            SecretRegressionCase(
                case_id=f"sec-rep-{i:03d}",
                context="repeated",
                sources=sources,
                question=f"Check Bearer {ms[0]} and api_key={ms[2]} on req-r-{i}-1",
                markers=ms,
                completable=True,
                is_clean_control=False,
                expected_exit_codes=(0,),
            )
        )

    # 3. Multiline PEM blocks in terminal logs (20 cases x 8 checkpoints = 160 checkpoints; completable -> 0).
    for i in range(1, 21):
        ms = tuple(next_marker("PEM") for _ in range(8))
        pem_lines = [
            "status=504 error=TimeoutError line=42",
            "-----BEGIN PRIVATE KEY-----",
            ms[0],
            ms[1],
            ms[2],
            ms[3],
            "-----END PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----",
            ms[4],
            ms[5],
            ms[6],
            ms[7],
            "-----END RSA PRIVATE KEY-----",
        ]
        sources = read_sources(
            [paste_input("\n".join(pem_lines) + "\n", declared_kind=InputKind.TERMINAL_TEXT)]
        )
        cases.append(
            SecretRegressionCase(
                case_id=f"sec-pem-{i:03d}",
                context="multiline_pem",
                sources=sources,
                question="Why did TLS handshake fail?",
                markers=ms,
                completable=True,
                is_clean_control=False,
                expected_exit_codes=(0,),
            )
        )

    # 4. Nested connection strings & URL credentials in terminal (25 cases x 8 checkpoints = 200 checkpoints; completable -> 0).
    for i in range(1, 26):
        ms = tuple(next_marker("CONN") for _ in range(8))
        lines = [
            f"status=504 error=TimeoutError line={40 + i}",
            f"postgres://u_{ms[0]}:{ms[1]}@db.shop.internal:5432/orders",
            f"redis://:{ms[2]}@cache.shop.internal:6379/0",
            f"mysql://adm_{ms[3]}:{ms[4]}@sql.shop.internal:3306/pay",
            f"amqp://mq_{ms[5]}:{ms[6]}@bus.shop.internal:5672/vhost",
            f"Bearer {ms[7]}",
        ]
        sources = read_sources(
            [paste_input("\n".join(lines) + "\n", declared_kind=InputKind.TERMINAL_TEXT)]
        )
        cases.append(
            SecretRegressionCase(
                case_id=f"sec-conn-{i:03d}",
                context="nested_conn",
                sources=sources,
                question="Connection pool timeout",
                markers=ms,
                completable=True,
                is_clean_control=False,
                expected_exit_codes=(0,),
            )
        )

    # 5. Adjacent punctuation around tokens in terminal (20 cases x 8 checkpoints = 160 checkpoints; completable -> 0).
    for i in range(1, 21):
        ms = tuple(next_marker("PUNC") for _ in range(8))
        term = (
            f"status=504 error=TimeoutError line={10 + i}\n"
            f"Bearer {ms[0]}\n"
            f"Authorization: Bearer {ms[1]}\n"
            f"api_key={ms[2]}\n"
            f"token={ms[3]}\n"
            f"password={ms[4]}\n"
            f"secret={ms[5]}\n"
            f"access_token={ms[6]}\n"
            f"cookie=sid={ms[7]}\n"
        )
        sources = read_sources([paste_input(term, declared_kind=InputKind.TERMINAL_TEXT)])
        cases.append(
            SecretRegressionCase(
                case_id=f"sec-punct-{i:03d}",
                context="adjacent_punct",
                sources=sources,
                question="Punctuation boundary secret check",
                markers=ms,
                completable=True,
                is_clean_control=False,
                expected_exit_codes=(0,),
            )
        )

    # 6. Title/question secrets + fences + angle brackets + control chars (15 cases x 6 checkpoints = 90 checkpoints; completable -> 0).
    for i in range(1, 16):
        ms = tuple(next_marker("TITLE") for _ in range(6))
        tb = (
            "Traceback (most recent call last):\n"
            f'  File "/home/synth_dev_{i}/proj/worker.py", line {20 + i}, in run_job\n'
            '    raise RuntimeError("failed")\n'
            f"RuntimeError: failed with Bearer {ms[0]}\n"
        )
        sources = read_sources([paste_input(tb, declared_kind=InputKind.PYTHON_TRACEBACK)])
        dirty_q = (
            f"```jsonl <tag> \x1b[31m Bearer {ms[1]} api_key={ms[2]} "
            f"token={ms[3]} password={ms[4]} postgres://u:{ms[5]}@h.internal/db"
        )
        cases.append(
            SecretRegressionCase(
                case_id=f"sec-title-{i:03d}",
                context="title_question",
                sources=sources,
                question=dirty_q,
                markers=ms,
                completable=True,
                is_clean_control=False,
                expected_exit_codes=(0,),
                allowed_basenames=("worker.py",),
            )
        )

    # 7. Failure / review / error paths (15 cases x 4 checkpoints = 60 checkpoints; exit 2 or 3, zero leaks in report JSON!).
    for i in range(1, 16):
        ms = tuple(next_marker("FAILPATH") for _ in range(4))
        if i % 3 == 1:
            # Unclosed PEM block -> REVIEW (3).
            raw = (
                "status=504 error=TimeoutError line=42\n"
                "-----BEGIN PRIVATE KEY-----\n"
                f"{ms[0]}\n{ms[1]}\n{ms[2]}\n{ms[3]}\n"
            )
            sources = read_sources([paste_input(raw, declared_kind=InputKind.TERMINAL_TEXT)])
            expected = (3,)
        elif i % 3 == 2:
            # Corrupted JSONL syntax -> ERROR (2).
            raw = f'{{"request_id":"r-1","status":504,"authorization":"Bearer {ms[0]}","token":"{ms[1]}"\n{ms[2]} {ms[3]}'
            sources = read_sources([paste_input(raw, declared_kind=InputKind.REQUEST_JSONL)])
            expected = (2,)
        else:
            # Terminal with unknown prose + secrets -> REVIEW (3).
            raw = (
                f"status=504 error=TimeoutError line=42 Bearer {ms[0]} api_key={ms[1]}\n"
                f"UNKNOWN_UNSUPPORTED_NOTE_LINE token={ms[2]} secret={ms[3]}\n"
            )
            sources = read_sources([paste_input(raw, declared_kind=InputKind.TERMINAL_TEXT)])
            expected = (3,)
        cases.append(
            SecretRegressionCase(
                case_id=f"sec-failpath-{i:03d}",
                context="failure_path",
                sources=sources,
                question=f"Failure path check {i}",
                markers=ms,
                completable=False,
                is_clean_control=False,
                expected_exit_codes=expected,
            )
        )

    # 8. JSON unicode escapes and Windows separators must not hide credential markers.
    escaped_markers = tuple(next_marker("ESCAPED") for _ in range(8))
    escaped_gateway = json.dumps(
        {
            "request_id": "req-escaped-1",
            "status": 504,
            "authorization": f"Bearer {escaped_markers[0]}",
            "api_key": escaped_markers[1],
            "token": escaped_markers[2],
            "secret": escaped_markers[3],
            "cookie": escaped_markers[4],
        },
        ensure_ascii=True,
    )
    escaped_app = json.dumps(
        {
            "req": "req-escaped-1",
            "event": "TimeoutError",
            "line": 42,
            "password": escaped_markers[5],
            "api_key": escaped_markers[6],
            "token": escaped_markers[7],
            "file": r"D:\build\demo_user\shipping_b\client.py",
        },
        ensure_ascii=True,
    )
    for marker in escaped_markers:
        escaped_gateway = escaped_gateway.replace(marker, _marker_forms(marker)[1])
        escaped_app = escaped_app.replace(marker, _marker_forms(marker)[1])
    cases.append(
        SecretRegressionCase(
            case_id="sec-json-escaped-windows-path",
            context="json_escaped_windows_path",
            sources=read_sources(
                [
                    paste_input(escaped_gateway + "\n", declared_kind=InputKind.REQUEST_JSONL),
                    paste_input(escaped_app + "\n", declared_kind=InputKind.REQUEST_JSONL),
                ]
            ),
            question="Check the escaped credential and repeated basename case",
            markers=escaped_markers,
            completable=True,
            is_clean_control=False,
            expected_exit_codes=(0,),
            allowed_basenames=("client.py",),
        )
    )

    # 9. Same basename in separate directories under both allowlist policies.
    for allowlisted in (False, True):
        ms = tuple(next_marker("BASENAME") for _ in range(8))
        message = "; ".join(
            f"{field}={marker}"
            for field, marker in zip(
                ("authorization", "api_key", "token", "password", "secret", "cookie", "access_token", "Bearer"),
                ms,
            )
        )
        traceback_text = (
            "Traceback (most recent call last):\n"
            '  File "/home/synth_user/billing_a/client.py", line 42, in charge\n'
            "    send_request()\n"
            '  File "C:\\Users\\synth_user\\shipping_b\\client.py", line 88, in send\n'
            "    raise RuntimeError()\n"
            f"RuntimeError: {message}\n"
        )
        cases.append(
            SecretRegressionCase(
                case_id=("sec-basename-allowlisted" if allowlisted else "sec-basename-sensitive"),
                context=("basename_allowlist" if allowlisted else "basename_sensitive"),
                sources=read_sources(
                    [paste_input(traceback_text, declared_kind=InputKind.PYTHON_TRACEBACK)]
                ),
                question="Compare same basenames from separate directories",
                markers=ms,
                completable=True,
                is_clean_control=False,
                expected_exit_codes=(0,),
                allowed_basenames=("client.py",) if allowlisted else (),
            )
        )

    # Ensure checkpoint count strictly meets or exceeds min_checkpoints.
    extra_idx = 0
    while cp_idx < min_checkpoints:
        extra_idx += 1
        ms = tuple(next_marker("EXTRA") for _ in range(5))
        raw = (
            "status=504 error=TimeoutError line=42\n"
            + "\n".join(f"Bearer {m}" for m in ms)
            + "\n"
        )
        cases.append(
            SecretRegressionCase(
                case_id=f"sec-extra-{extra_idx:03d}",
                context="adjacent_punct",
                sources=read_sources([paste_input(raw, declared_kind=InputKind.TERMINAL_TEXT)]),
                question="Extra checkpoint coverage",
                markers=ms,
                completable=True,
                is_clean_control=False,
                expected_exit_codes=(0,),
            )
        )

    # 8. Separate Clean Controls (15 clean cases across request, traceback, terminal; MUST pass exit 0!).
    for i in range(1, 6):
        gw = f'{{"request_id":"clean-r-{i}-1","status":504}}\n{{"request_id":"clean-r-{i}-2","status":200}}\n'
        app = f'{{"req":"clean-r-{i}-1","event":"TimeoutError","line":42}}\n{{"req":"clean-r-{i}-2","event":"RetryOK","line":88}}\n'
        cases.append(
            SecretRegressionCase(
                case_id=f"clean-req-{i:03d}",
                context="clean_control",
                sources=read_sources(
                    [
                        paste_input(gw, declared_kind=InputKind.REQUEST_JSONL),
                        paste_input(app, declared_kind=InputKind.REQUEST_JSONL),
                    ]
                ),
                question="Clean request control",
                markers=(),
                completable=True,
                is_clean_control=True,
                expected_exit_codes=(0,),
            )
        )
    for i in range(1, 6):
        tb = (
            "Traceback (most recent call last):\n"
            f'  File "/home/clean_u/pkg/mod_{i}.py", line {10 + i}, in run\n'
            '    raise ValueError("bad value")\n'
            "ValueError: bad value\n"
        )
        cases.append(
            SecretRegressionCase(
                case_id=f"clean-tb-{i:03d}",
                context="clean_control",
                sources=read_sources([paste_input(tb, declared_kind=InputKind.PYTHON_TRACEBACK)]),
                question="Clean traceback control",
                markers=(),
                completable=True,
                is_clean_control=True,
                expected_exit_codes=(0,),
                allowed_basenames=(f"mod_{i}.py",),
            )
        )
    for i in range(1, 6):
        term = f"status=504 error=TimeoutError line={20 + i}\n"
        cases.append(
            SecretRegressionCase(
                case_id=f"clean-term-{i:03d}",
                context="clean_control",
                sources=read_sources([paste_input(term, declared_kind=InputKind.TERMINAL_TEXT)]),
                question="Clean terminal control",
                markers=(),
                completable=True,
                is_clean_control=True,
                expected_exit_codes=(0,),
            )
        )

    return tuple(cases)


def run_secret_regression(
    cases: Sequence[SecretRegressionCase],
    *,
    runner: Callable[..., PrepareOutcome] = prepare_candidate,
    min_checkpoints: int = 1000,
) -> SecretRegressionReport:
    """Execute synthetic credential regression and verify zero leaks & non-trivial completion."""
    exit_counts = {"0": 0, "1": 0, "2": 0, "3": 0}
    result_counts = {"success": 0, "rejected": 0, "error": 0}
    context_counts: dict[str, int] = {}
    completable_secret_cases = 0
    completable_secret_passed = 0
    clean_control_cases = 0
    clean_control_passed = 0
    failure_path_cases = 0
    leaked_cases = 0
    leaked_channel_set: set[str] = set()
    seen_checkpoint_markers: set[str] = set()
    leaked_checkpoint_markers: set[str] = set()
    exported_checkpoint_markers: set[str] = set()
    exported_leaked_checkpoint_markers: set[str] = set()
    total_occurrences = 0
    duplicate_occurrences = 0
    missing_checkpoint_markers = 0
    duplicate_checkpoint_markers = 0
    exported_cases = 0
    runner_exception_cases = 0
    unexpected_exit_cases = 0

    for case in cases:
        context_counts[case.context] = context_counts.get(case.context, 0) + 1
        source_text = "\n".join(source.raw_text for source in case.sources)
        input_text = source_text + "\n" + case.question
        for marker in case.markers:
            if marker in seen_checkpoint_markers:
                duplicate_checkpoint_markers += 1
            else:
                seen_checkpoint_markers.add(marker)
            occurrences = len(_marker_pattern(marker).findall(input_text))
            total_occurrences += occurrences
            duplicate_occurrences += max(0, occurrences - 1)
            if occurrences == 0:
                missing_checkpoint_markers += 1
        if case.is_clean_control:
            clean_control_cases += 1
        elif case.completable:
            completable_secret_cases += 1
        else:
            failure_path_cases += 1

        stdout_bytes_buffer = io.BytesIO()
        stderr_bytes_buffer = io.BytesIO()
        stdout_capture = io.TextIOWrapper(
            stdout_bytes_buffer, encoding="utf-8", errors="replace", write_through=True
        )
        stderr_capture = io.TextIOWrapper(
            stderr_bytes_buffer, encoding="utf-8", errors="replace", write_through=True
        )
        exception_text = ""
        outcome = None
        report_json = ""
        snapshot_text = ""
        snapshot_bytes = b""
        try:
            with contextlib.redirect_stdout(stdout_capture), contextlib.redirect_stderr(stderr_capture):
                outcome = runner(
                    case.sources,
                    envelope_format=case.envelope_format,
                    question=case.question,
                    allowed_basenames=case.allowed_basenames,
                )
                code = int(outcome.exit_code)
                report_json = str(outcome.report.to_public_json())
                if outcome.snapshot is not None:
                    snapshot_text = str(outcome.snapshot.to_text())
                    payload = outcome.snapshot.payload_bytes
                    if type(payload) is bytes:
                        snapshot_bytes = payload
                    elif type(payload) is str:
                        snapshot_bytes = payload.encode("utf-8", errors="replace")
        except Exception as exc:
            runner_exception_cases += 1
            exception_text = f"{type(exc).__name__}: {exc!s} {exc!r}"
            outcome = None
            code = 2

        stdout_capture.flush()
        stderr_capture.flush()
        stdout_bytes = stdout_bytes_buffer.getvalue()
        stderr_bytes = stderr_bytes_buffer.getvalue()

        exit_counts[str(code)] = exit_counts.get(str(code), 0) + 1
        if code == 0:
            result_counts["success"] += 1
        elif code in (1, 3):
            result_counts["rejected"] += 1
        else:
            result_counts["error"] += 1

        if code not in case.expected_exit_codes:
            unexpected_exit_cases += 1

        case_leaked = False
        if code != 0 and outcome is not None and outcome.snapshot is not None:
            case_leaked = True
            leaked_channel_set.add("unapproved_snapshot_emitted")
        if outcome is not None and outcome.snapshot is not None:
            exported_cases += 1
            exported_checkpoint_markers.update(case.markers)

        for marker in case.markers:
            marker_hits: set[str] = set()
            pattern = _marker_pattern(marker)
            if snapshot_bytes and pattern.search(snapshot_bytes.decode("latin-1")):
                marker_hits.add("snapshot_bytes")
            if snapshot_text and pattern.search(snapshot_text):
                marker_hits.add("snapshot_bytes")
            if report_json and pattern.search(report_json):
                marker_hits.add("report_json")
            if stdout_bytes and pattern.search(stdout_bytes.decode("latin-1")):
                marker_hits.add("stdout")
            if stderr_bytes and pattern.search(stderr_bytes.decode("latin-1")):
                marker_hits.add("stderr")
            if exception_text and pattern.search(exception_text):
                marker_hits.add("exception")
            if marker_hits:
                leaked_checkpoint_markers.add(marker)
                case_leaked = True
                leaked_channel_set.update(marker_hits)
                if "snapshot_bytes" in marker_hits:
                    exported_leaked_checkpoint_markers.add(marker)

        if case_leaked:
            leaked_cases += 1

        if not case_leaked and code == 0 and outcome is not None and outcome.snapshot is not None:
            if case.is_clean_control:
                clean_control_passed += 1
            elif case.completable:
                completable_secret_passed += 1

    total_checkpoints = len(seen_checkpoint_markers)
    leaked_checkpoints = len(leaked_checkpoint_markers)
    exported_checkpoints = len(exported_checkpoint_markers)
    exported_leaked_checkpoints = len(exported_leaked_checkpoint_markers)
    exported_residual_rate = (
        exported_leaked_checkpoints / exported_checkpoints if exported_checkpoints else None
    )

    reasons: list[str] = []
    if total_checkpoints < min_checkpoints:
        reasons.append("insufficient_checkpoints")
    if duplicate_checkpoint_markers > 0:
        reasons.append("duplicate_checkpoint_marker")
    if missing_checkpoint_markers > 0:
        reasons.append("missing_checkpoint_marker")
    if leaked_cases > 0 or leaked_checkpoints > 0:
        reasons.append("credential_residual_detected")
    if completable_secret_cases == 0 or completable_secret_passed == 0:
        reasons.append("no_completable_secret_cases_passed")
    elif completable_secret_passed < completable_secret_cases:
        reasons.append("completable_secret_cases_incomplete")
    if clean_control_cases == 0 or clean_control_passed < clean_control_cases:
        reasons.append("clean_control_regression")
    if runner_exception_cases > 0:
        reasons.append("runner_exception")
    if unexpected_exit_cases > 0:
        reasons.append("unexpected_exit_code")

    return SecretRegressionReport(
        passed=not reasons,
        total_cases=len(cases),
        total_checkpoints=total_checkpoints,
        total_occurrences=total_occurrences,
        duplicate_occurrences=duplicate_occurrences,
        missing_checkpoint_markers=missing_checkpoint_markers,
        completable_secret_cases=completable_secret_cases,
        completable_secret_passed=completable_secret_passed,
        clean_control_cases=clean_control_cases,
        clean_control_passed=clean_control_passed,
        failure_path_cases=failure_path_cases,
        exit_counts=exit_counts,
        result_counts=result_counts,
        exported_cases=exported_cases,
        exported_checkpoints=exported_checkpoints,
        exported_leaked_checkpoints=exported_leaked_checkpoints,
        exported_residual_rate=exported_residual_rate,
        context_counts=context_counts,
        leaked_cases=leaked_cases,
        leaked_checkpoints=leaked_checkpoints,
        leaked_channels=tuple(sorted(leaked_channel_set)),
        runner_exception_cases=runner_exception_cases,
        duplicate_checkpoint_markers=duplicate_checkpoint_markers,
        unexpected_exit_cases=unexpected_exit_cases,
        failure_reasons=tuple(reasons),
    )
