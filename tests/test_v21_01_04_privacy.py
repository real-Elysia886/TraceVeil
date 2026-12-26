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

from traceveil.v2.candidate_parser import parse_external_candidate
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


def _http_sources(request_id, **extra):
    records = (
        {"req": request_id, "status": 504, **extra},
        {"req": request_id, "event": "Timeout", "line": 42},
    )
    return read_sources([
        paste_input(json.dumps(row) + "\n", declared_kind=InputKind.REQUEST_JSONL) for row in records
    ])


_EXTERNAL_ROWS = (
    '{"source":1,"record":1,"req":"EXT_A","status":504}',
    '{"source":2,"record":1,"req":"EXT_A","event":"Timeout","line":42}',
)


def _external_candidate(extra: str = "") -> bytes:
    first, second = _EXTERNAL_ROWS
    if extra:
        first = first[:-1] + "," + extra + "}"
    return f"{first}\n{second}\n".encode()


class V210104PrivacyTests(unittest.TestCase):
    def test_email_and_request_id_with_the_same_spelling_keep_both_policies(self):
        # A local mailbox has no FQDN that would separately trigger a host match.
        address = "Support@Intranet"
        sources = _http_sources(address, email=address)
        for candidate, expected in (
            (_external_candidate('"debug":"unrelated"'), SectionStatus.PASS),
            (_external_candidate('"debug":"SUPPORT@intranet"'), SectionStatus.FAIL),
            (_external_candidate(r'"debug":"SUPPORT\u0040intranet"'), SectionStatus.FAIL),
        ):
            result = audit_candidate(sources, candidate)
            self.assertEqual(result.report.privacy.status, expected, result.report.to_public_dict())
            self.assertNotIn(address, str(result.report.to_public_dict()))

    def test_external_unknown_fields_keep_numeric_privacy_values_visible(self):
        sources = _http_sources("abc-001", db_password=1947.28)
        for token in ("1947.28", "1.94728e3", "194728e-2"):
            with self.subTest(token=token):
                result = audit_candidate(sources, _external_candidate(f'"debug":[{token}]'))
                self.assertEqual(result.exit_code, 1, result.report.to_public_dict())
                self.assertEqual(result.report.privacy.status, SectionStatus.FAIL)
                reason = "original_value_residual" if token == "1947.28" else "decoded_candidate_residual"
                self.assertIn(reason, result.report.privacy.reason_codes)
        self.assertEqual(audit_candidate(sources, _external_candidate('"debug":194728e-3')).exit_code, 0)

        for credential in (["1947.28", 1947.28], [1947.28, "1947.28"]):
            with self.subTest(credential=credential):
                sources = _http_sources("abc-001", db_password=credential)
                result = audit_candidate(sources, _external_candidate('"vendor":194728e-2'))
                self.assertEqual(result.exit_code, 1)
                self.assertIn("decoded_candidate_residual", result.report.privacy.reason_codes)

    def test_external_unknown_field_cannot_hide_short_numeric_request_id(self):
        clean = _external_candidate('"vendor":"unrelated"')
        mapped = parse_external_candidate(_external_candidate()).mapped_sha256
        self.assertIsNotNone(mapped)
        for request_id in (42, "42"):
            sources = _http_sources(request_id)
            # The legitimate line number in the second row is also 42.
            self.assertEqual(audit_candidate(sources, clean).exit_code, 0)
            for field in ('"debug":42', '"42":"vendor-key"', r'"\u0034\u0032":"key"',
                          r'"debug":["\u0034\u0032"]', '"debug":[{"line":4.2e1}]'):
                with self.subTest(request_id=request_id, field=field):
                    candidate = _external_candidate(field)
                    parsed = parse_external_candidate(candidate)
                    self.assertEqual(parsed.mapped_sha256, mapped)
                    self.assertEqual(parsed.status, SectionStatus.PASS)
                    result = audit_candidate(sources, candidate)
                    self.assertEqual(result.exit_code, 1, result.report.to_public_dict())
                    self.assertEqual(result.report.privacy.status, SectionStatus.FAIL)
                    self.assertIn("structured_short_residual", result.report.privacy.reason_codes)

    def test_untrusted_header_does_not_hide_short_ids_in_readable_records(self):
        sources = _http_sources(42)
        clean = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL)
        rows = [json.loads(line) for line in clean.snapshot.payload_bytes.splitlines()]
        rows[0]["version"] = 99
        for row in rows[1:]:
            row["fields"]["request"] = "42"
        result = audit_candidate(sources, "\n".join(map(json.dumps, rows)).encode())
        self.assertEqual(result.exit_code, 1)
        self.assertIn("unsupported_version", result.report.coverage.reason_codes)
        self.assertIn("structured_short_residual", result.report.privacy.reason_codes)

    def test_bundle_metadata_is_scanned_outside_declared_records(self):
        sources = _http_sources(42)
        groups = [{"source": i, "records": [json.loads(row)]} for i, row in enumerate(_EXTERNAL_ROWS, 1)]
        bundle = {"format": "external-bundle-v1", "sources": groups}
        self.assertEqual(audit_candidate(sources, json.dumps(bundle).encode()).exit_code, 0)
        for container in (bundle, groups[0]):
            container["vendor"] = {"records": [{"source": 42}]}
            result = audit_candidate(sources, json.dumps(bundle, indent=2).encode())
            self.assertEqual(result.exit_code, 1, result.report.to_public_dict())
            self.assertIn("structured_short_residual", result.report.privacy.reason_codes)
            del container["vendor"]

    def test_normalized_identity_columns_cannot_reappear_in_question(self):
        for key in ("User-Email", " user ", "Client-IP", " HOST "):
            with self.subTest(key=key):
                sources = _http_sources("abc-001", **{key: "syntheticid"})
                clean = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL)
                self.assertTrue(clean.approved, clean.report.to_public_dict())
                changed = _change_header(clean.snapshot.payload_bytes, question="syntheticid")
                result = audit_candidate(sources, changed)
                self.assertEqual(result.exit_code, 1)
                self.assertEqual(result.report.privacy.status, SectionStatus.FAIL)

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
        for question in ("the value was ab", "ab"):
            with self.subTest(question=question):
                candidate = _change_header(prepared.snapshot.payload_bytes, question=question)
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
