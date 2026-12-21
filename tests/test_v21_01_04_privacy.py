"""Short request-ID and protocol-key privacy regressions for V21-01-04."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

from traceveil.v2.contracts import EnvelopeFormat, InputKind, SectionStatus
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.service import audit_candidate, prepare_candidate


_SHORT_ID_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_])ab(?![A-Za-z0-9_])")


def _sources_with_short_request_id():
    gateway = '{"request_id":"ab","status":504,"authorization":"SYNTHETIC_CREDENTIAL_456789"}\n'
    app = '{"req":"ab","event":"TimeoutError","line":42}\n'
    return read_sources(
        [
            paste_input(gateway, declared_kind=InputKind.REQUEST_JSONL),
            paste_input(app, declared_kind=InputKind.REQUEST_JSONL),
        ]
    )


def _request_source_texts() -> tuple[str, str]:
    return (
        '{"request_id":"ab","status":504,"authorization":"SYNTHETIC_CREDENTIAL_456789"}\n',
        '{"req":"ab","event":"TimeoutError","line":42}\n',
    )


def _source_with_home_user(username: str):
    traceback = (
        "Traceback (most recent call last):\n"
        f'  File "/home/{username}/app.py", line 3, in <module>\n'
        "    import requests\n"
        "ModuleNotFoundError: No module named 'requests'\n"
    )
    return read_sources([paste_input(traceback, declared_kind=InputKind.PYTHON_TRACEBACK)])[0]


def _change_header(payload: bytes, *, question: str | None = None) -> bytes:
    lines = payload.decode("utf-8").splitlines(keepends=True)
    for idx, line in enumerate(lines):
        if '"format":"traceveil-share-v1"' not in line:
            continue
        header = json.loads(line)
        if question is not None:
            header["question"] = question
        lines[idx] = json.dumps(header, ensure_ascii=False, separators=(",", ":")) + "\n"
        return "".join(lines).encode("utf-8")
    raise AssertionError("candidate header was not found")


def _replace_header_question_with_json_escape(payload: bytes) -> bytes:
    marker = b'"question":""'
    escaped = b'"question":"original request was \\u0061\\u0062"'
    if marker not in payload:
        marker = b'"question":"?"'
    if marker not in payload:
        # Replace the generated header's question regardless of its original text.
        import re

        changed, count = re.subn(
            rb'"question":"(?:\\.|[^"\\])*"',
            escaped,
            payload,
            count=1,
        )
        if count != 1:
            raise AssertionError("candidate question property was not found")
        return changed
    return payload.replace(marker, escaped, 1)


def _record_candidate_with_dynamic_leaks(payload: bytes) -> bytes:
    lines = payload.decode("utf-8").splitlines(keepends=True)
    for idx, line in enumerate(lines):
        if '"source":' not in line or '"fields":' not in line:
            continue
        record = json.loads(line)
        record["fields"]["debug_note"] = "original request was ab"
        record["demo_leak"] = "x"
        lines[idx] = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        return "".join(lines).encode("utf-8")
    raise AssertionError("candidate record was not found")


class V210104PrivacyTests(unittest.TestCase):
    def test_question_short_request_id_raw_and_unicode_json_escape_fail_in_both_envelopes(self):
        sources = _sources_with_short_request_id()
        for envelope in (EnvelopeFormat.JSONL, EnvelopeFormat.MARKDOWN):
            with self.subTest(envelope=envelope, representation="raw"):
                clean = prepare_candidate(sources, envelope_format=envelope)
                self.assertEqual(clean.exit_code, 0)
                assert clean.snapshot is not None
                candidate = _change_header(
                    clean.snapshot.payload_bytes,
                    question="original request was ab",
                )
                result = audit_candidate(sources, candidate)
                self.assertEqual(result.exit_code, 1, result.report.to_public_dict())
                report_text = json.dumps(result.report.to_public_dict(), ensure_ascii=False)
                self.assertIsNone(_SHORT_ID_TOKEN_RE.search(report_text))

            with self.subTest(envelope=envelope, representation="unicode_escape"):
                clean = prepare_candidate(sources, envelope_format=envelope)
                assert clean.snapshot is not None
                candidate = _replace_header_question_with_json_escape(
                    clean.snapshot.payload_bytes
                )
                result = audit_candidate(sources, candidate)
                self.assertEqual(result.exit_code, 1, result.report.to_public_dict())
                report_text = json.dumps(result.report.to_public_dict(), ensure_ascii=False)
                self.assertIsNone(_SHORT_ID_TOKEN_RE.search(report_text))

    def test_protocol_keys_do_not_cause_user_demo_or_line_false_positive(self):
        for username in ("demo", "line", "alice", "traceback", "frame"):
            sources = [_source_with_home_user(username)]
            for envelope in (EnvelopeFormat.JSONL, EnvelopeFormat.MARKDOWN):
                with self.subTest(username=username, envelope=envelope):
                    prepared = prepare_candidate(
                        sources,
                        envelope_format=envelope,
                        allowed_basenames={"app.py"},
                    )
                    self.assertEqual(prepared.exit_code, 0, prepared.report.to_public_dict())
                    assert prepared.snapshot is not None
                    clean_audit = audit_candidate(
                        sources,
                        prepared.snapshot.payload_bytes,
                        allowed_basenames={"app.py"},
                    )
                    self.assertEqual(clean_audit.exit_code, 0)

                    # Same token in dynamic question content remains protected.
                    candidate = _change_header(
                        prepared.snapshot.payload_bytes,
                        question=f"leaked {username} user",
                    )
                    leaked = audit_candidate(
                        sources,
                        candidate,
                        allowed_basenames={"app.py"},
                    )
                    self.assertEqual(leaked.exit_code, 1, leaked.report.to_public_dict())

    def test_normal_short_words_and_diagnostic_numbers_remain_safe(self):
        sources = _sources_with_short_request_id()
        prepared = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL)
        assert prepared.snapshot is not None
        candidate = _change_header(
            prepared.snapshot.payload_bytes,
            question="about table status=504 line=42",
        )
        result = audit_candidate(sources, candidate)
        self.assertEqual(result.exit_code, 0, result.report.to_public_dict())

    def test_ambiguous_bare_short_id_requires_review(self):
        sources = _sources_with_short_request_id()
        prepared = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL)
        assert prepared.snapshot is not None
        candidate = _change_header(prepared.snapshot.payload_bytes, question="the value was ab")
        result = audit_candidate(sources, candidate)
        self.assertEqual(result.exit_code, 3, result.report.to_public_dict())
        self.assertEqual(result.report.privacy.status, SectionStatus.REVIEW)

    def test_unknown_key_and_dynamic_value_still_scan_original_username(self):
        sources = [_source_with_home_user("demo")]
        prepared = prepare_candidate(
            sources,
            envelope_format=EnvelopeFormat.JSONL,
            allowed_basenames={"app.py"},
        )
        assert prepared.snapshot is not None
        lines = prepared.snapshot.payload_bytes.decode("utf-8").splitlines(keepends=True)
        for idx, line in enumerate(lines):
            if '"source":' not in line or '"fields":' not in line:
                continue
            record = json.loads(line)
            record["demo_leak"] = "safe-looking"
            record["fields"]["debug_note"] = "demo"
            lines[idx] = json.dumps(record, separators=(",", ":")) + "\n"
            break
        else:
            self.fail("candidate record was not found")
        result = audit_candidate(
            sources,
            "".join(lines).encode("utf-8"),
            allowed_basenames={"app.py"},
        )
        self.assertEqual(result.report.privacy.status, SectionStatus.FAIL)
        self.assertEqual(result.exit_code, 1)

    def test_cli_report_does_not_echo_short_id_or_synthetic_secret(self):
        gateway_text, app_text = _request_source_texts()
        sources = _sources_with_short_request_id()
        prepared = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL)
        assert prepared.snapshot is not None
        candidate = _change_header(
            prepared.snapshot.payload_bytes,
            question="original request was ab",
        )
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            gateway = root / "gateway.jsonl"
            app = root / "app.jsonl"
            output = root / "candidate.jsonl"
            gateway.write_text(gateway_text, encoding="utf-8")
            app.write_text(app_text, encoding="utf-8")
            output.write_bytes(candidate)
            env = os.environ.copy()
            env["PYTHONPATH"] = str(project / "src")
            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "traceveil",
                    "audit",
                    "--source",
                    str(gateway),
                    "--source",
                    str(app),
                    "--kind",
                    "request-jsonl",
                    "--candidate",
                    str(output),
                    "--profile",
                    "request",
                ],
                cwd=project,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=20,
            )
        self.assertEqual(completed.returncode, 1, completed.stderr)
        self.assertEqual(json.loads(completed.stdout)["exit_code"], 1)
        self.assertIsNone(_SHORT_ID_TOKEN_RE.search(completed.stdout + completed.stderr))
        self.assertNotIn("SYNTHETIC_CREDENTIAL_456789", completed.stdout + completed.stderr)

    def test_extra_dynamic_keys_and_outside_prose_are_still_scanned(self):
        sources = _sources_with_short_request_id()
        prepared = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL)
        assert prepared.snapshot is not None
        candidate = _record_candidate_with_dynamic_leaks(prepared.snapshot.payload_bytes)
        result = audit_candidate(sources, candidate)
        self.assertEqual(result.exit_code, 1, result.report.to_public_dict())

        outside_prose = (
            b"# leaked original request was ab\n"
            + prepared.snapshot.payload_bytes
        )
        prose_result = audit_candidate(sources, outside_prose)
        self.assertEqual(prose_result.exit_code, 1, prose_result.report.to_public_dict())
        self.assertIsNone(
            _SHORT_ID_TOKEN_RE.search(json.dumps(prose_result.report.to_public_dict()))
        )

    def test_unstructured_external_text_keeps_full_raw_scan(self):
        sources = _sources_with_short_request_id()
        candidate = b"Third-party report says original request was ab and retained no other fields.\n"
        result = audit_candidate(sources, candidate)
        self.assertEqual(result.report.privacy.status, SectionStatus.FAIL)
        self.assertEqual(result.exit_code, 1)
        self.assertIsNone(
            _SHORT_ID_TOKEN_RE.search(json.dumps(result.report.to_public_dict()))
        )


if __name__ == "__main__":
    unittest.main()
