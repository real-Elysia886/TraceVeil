"""Synthetic credential-component and equivalent-encoding regressions for V22-01."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from traceveil.v2.contracts import EnvelopeFormat, InputKind, LocalDiagnosticQuery, QueryKind
from traceveil.v2.desktop_app import DesktopAppController
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.project import project_sources
from traceveil.v2.service import audit_candidate, prepare_candidate


QUERY = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=502)


class _MemoryClipboard:
    def __init__(self) -> None:
        self.writes: list[str] = []

    def write_text(self, text: str) -> None:
        self.writes.append(text)


def _source(first: dict, second: dict):
    text = "\n".join(
        json.dumps(row, ensure_ascii=False, separators=(",", ":"))
        for row in (first, second)
    ) + "\n"
    return read_sources([paste_input(text, declared_kind=InputKind.REQUEST_JSONL)])


def _external_rows(*, file_value: str | None = None, extra: dict | None = None) -> bytes:
    first = {"source": 1, "record": 1, "request_id": "EXT_REQ", "status": 502}
    second = {"source": 1, "record": 2, "req": "EXT_REQ", "event": "TimeoutError", "line": 42}
    if file_value is not None:
        second["file"] = file_value
    if extra:
        second.update(extra)
    return ("\n".join(json.dumps(row, ensure_ascii=False, separators=(",", ":")) for row in (first, second)) + "\n").encode("utf-8")


def _wire_variant(text: str, *, escaped_at: bool = False, escaped_dot: bool = False) -> str:
    result = text
    if escaped_at:
        result = result.replace("@", r"\u0040")
    if escaped_dot:
        result = result.replace(".", r"\u002e")
    return result


class V2201CredentialTests(unittest.TestCase):
    def test_deep_native_json_is_bounded_in_service_desktop_and_cli(self):
        secret = "SYNTH_DEEP_CREDENTIAL_CANARY_4821"
        header = json.dumps({
            "format": "traceveil-share-v1", "version": 1, "profile": "request",
            "question": "", "synthetic_demo": False,
        }, separators=(",", ":"))
        nested = "[" * 1100 + json.dumps(secret) + "]" * 1100
        record = (
            '{"source":1,"record":1,"kind":"request_gateway","fields":'
            '{"request":"alias-1","opaque_payload":' + nested + "}}"
        )
        candidate = (header + "\n" + record + "\n").encode("utf-8")
        sources = _source(
            {"request_id": "abc-181", "status": 502},
            {"req": "abc-181", "event": "TimeoutError", "line": 42},
        )

        service_result = audit_candidate(sources, candidate)
        self.assertEqual(service_result.exit_code, 3, service_result.report.to_public_dict())
        self.assertNotIn(secret, service_result.report.to_public_json())

        desktop = DesktopAppController(_MemoryClipboard())
        desktop.add_pasted_source(
            '{"request_id":"abc-181","status":502}\n',
            declared_kind=InputKind.REQUEST_JSONL,
        )
        desktop.add_pasted_source(
            '{"req":"abc-181","event":"TimeoutError","line":42}\n',
            declared_kind=InputKind.REQUEST_JSONL,
        )
        desktop_result = desktop.audit_external_candidate(candidate)
        self.assertEqual(desktop_result.exit_code, 3, desktop_result.report.to_public_dict())
        self.assertNotIn(secret, desktop_result.report.to_public_json())

        with tempfile.TemporaryDirectory(prefix="traceveil-deep-json-") as directory:
            root = Path(directory)
            source_a = root / "gateway.jsonl"
            source_b = root / "app.jsonl"
            candidate_path = root / "candidate.jsonl"
            source_a.write_text('{"request_id":"abc-181","status":502}\n', encoding="utf-8")
            source_b.write_text('{"req":"abc-181","event":"TimeoutError","line":42}\n', encoding="utf-8")
            candidate_path.write_bytes(candidate)
            environment = dict(os.environ)
            environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
            environment["PYTHONDONTWRITEBYTECODE"] = "1"
            cli = subprocess.run(
                [
                    sys.executable, "-m", "traceveil", "audit",
                    "--source", str(source_a), "--source", str(source_b),
                    "--kind", "request-jsonl", "--candidate", str(candidate_path),
                    "--profile", "request", "--external-map", "none",
                ],
                cwd=root,
                env=environment,
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
                timeout=30,
            )
            self.assertEqual(cli.returncode, 3, cli.stdout + cli.stderr)
            self.assertNotIn(secret, cli.stdout + cli.stderr)

    def test_credential_components_returned_in_required_event_block_prepare_and_snapshot(self):
        cases = (
            ("authorization", "Bearer demoOnlyXYZ01234", "demoOnlyXYZ01234"),
            ("authorization", "Basic dXNlcjpzZWNyZXRiYXNlNjQ=", "dXNlcjpzZWNyZXRiYXNlNjQ="),
            ("cookie", "sid=COOKIE_ONLY_ABC123; theme=light", "COOKIE_ONLY_ABC123"),
            ("token", ["ARRAY_ONLY_ABC123", "ARRAY_ONLY_DEF456"], "ARRAY_ONLY_ABC123"),
            ("token", {"primary": "OBJECT_ONLY_ABC123", "nested": {"member": "OBJECT_ONLY_DEF456"}}, "OBJECT_ONLY_DEF456"),
            ("cookie", {"sid": "COOKIE_OBJECT_ABC123", "theme": "light"}, "COOKIE_OBJECT_ABC123"),
        )
        for key, secret, leaked in cases:
            with self.subTest(key=key):
                sources = _source(
                    {"request_id": "abc-181", "status": 502, key: secret},
                    {"req": "abc-181", "event": f"TimeoutError using {leaked}", "line": 42},
                )
                outcome = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL, query=QUERY)
                self.assertEqual(outcome.exit_code, 1, outcome.report.to_public_dict())
                self.assertIsNone(outcome.snapshot)
                self.assertNotIn(leaked, json.dumps(outcome.report.to_public_dict()))
                independently_audited = audit_candidate(
                    sources,
                    _external_rows(extra={"event": f"TimeoutError using {leaked}"}),
                    profile="request",
                    query=QUERY,
                    external_mapping="external-jsonl-v1",
                )
                self.assertEqual(independently_audited.exit_code, 1)
                self.assertNotIn(leaked, json.dumps(independently_audited.report.to_public_dict()))

    def test_credential_component_depth_and_size_limits_require_review(self):
        cases = []
        nested: object = "NESTED_SECRET_ABC123"
        for _ in range(14):
            nested = [nested]
        cases.append(nested)
        cases.append([f"ARRAY_SECRET_{index:04d}" for index in range(1025)])
        for value in cases:
            with self.subTest(size=len(value) if isinstance(value, list) else "depth"):
                sources = _source(
                    {"request_id": "abc-181", "status": 502, "token": value},
                    {"req": "abc-181", "event": "TimeoutError", "line": 42},
                )
                outcome = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL, query=QUERY)
                self.assertEqual(outcome.exit_code, 3, outcome.report.to_public_dict())
                self.assertIsNone(outcome.snapshot)

    def test_sensitive_question_components_are_removed_before_approval(self):
        cases = (
            ("authorization", "Bearer QUESTION_BEARER_12345", "QUESTION_BEARER_12345"),
            ("cookie", "sid=QUESTION_COOKIE_12345; theme=light", "QUESTION_COOKIE_12345"),
            ("token", ["QUESTION_ARRAY_12345"], "QUESTION_ARRAY_12345"),
            ("token", {"primary": "QUESTION_OBJECT_12345"}, "QUESTION_OBJECT_12345"),
        )
        for key, protected, question_component in cases:
            with self.subTest(key=key):
                sources = _source(
                    {"request_id": "abc-181", "status": 502, key: protected},
                    {"req": "abc-181", "event": "TimeoutError", "line": 42},
                )
                outcome = prepare_candidate(
                    sources,
                    envelope_format=EnvelopeFormat.JSONL,
                    query=QUERY,
                    question=f"Investigate {question_component}",
                )
                self.assertEqual(outcome.exit_code, 0, outcome.report.to_public_dict())
                assert outcome.snapshot is not None
                self.assertNotIn(question_component.encode(), outcome.snapshot.payload_bytes)
                self.assertEqual(outcome.report.query_summary["matched_count"], 1)

    def test_equivalent_json_escapes_cover_sixteen_residual_and_eight_clean_pairs(self):
        email = "alice@example.test"
        first = json.dumps(
            {"request_id": "a-181", "status": 502, "user_email": email},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        second = json.dumps(
            {"req": "a-181", "event": "TimeoutError", "line": 42},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        source_variants = [
            _wire_variant(first, escaped_at=at, escaped_dot=dot) + "\n" + second + "\n"
            for at, dot in ((False, False), (True, False), (False, True), (True, True))
        ]
        residual_variants = [
            _wire_variant(
                json.dumps({"request_id": "newAlias", "status": 502, "extra": email}, separators=(",", ":"))
                + "\n"
                + json.dumps({"req": "newAlias", "event": "TimeoutError", "line": 42}, separators=(",", ":"))
                + "\n",
                escaped_at=at,
                escaped_dot=dot,
            )
            for at, dot in ((False, False), (True, False), (False, True), (True, True))
        ]
        clean_base = (
            json.dumps({"request_id": "newAlias", "status": 502, "extra": "safe.note"}, separators=(",", ":"))
            + "\n"
            + json.dumps({"req": "newAlias", "event": "TimeoutError", "line": 42}, separators=(",", ":"))
            + "\n"
        )
        clean_variants = [_wire_variant(clean_base, escaped_dot=dot) for dot in (False, True)]

        decoded_source = [json.loads(line) for line in source_variants[0].splitlines()]
        for wire in source_variants:
            self.assertEqual([json.loads(line) for line in wire.splitlines()], decoded_source)
        for group in (residual_variants, clean_variants):
            decoded_candidate = [json.loads(line) for line in group[0].splitlines()]
            for wire in group:
                self.assertEqual([json.loads(line) for line in wire.splitlines()], decoded_candidate)

        residual_runs = 0
        clean_runs = 0
        for source_text in source_variants:
            sources = read_sources([paste_input(source_text, declared_kind=InputKind.REQUEST_JSONL)])
            for candidate in residual_variants:
                with self.subTest(source=source_variants.index(source_text), candidate=residual_variants.index(candidate)):
                    self.assertEqual(audit_candidate(sources, candidate.encode(), query=QUERY).exit_code, 1)
                    residual_runs += 1
            for candidate in clean_variants:
                with self.subTest(source=source_variants.index(source_text), clean=candidate in clean_variants):
                    self.assertEqual(audit_candidate(sources, candidate.encode(), query=QUERY).exit_code, 0)
                    clean_runs += 1
        self.assertEqual(residual_runs, 16)
        self.assertEqual(clean_runs, 8)

    def test_filename_residuals_cover_relative_absolute_windows_and_bare_names(self):
        paths = (
            "folder/client.py",
            "/home/demo_user/app/client.py",
            r"C:\Users\demo_user\app\client.py",
            "client.py",
        )
        for path in paths:
            with self.subTest(path=path):
                sources = _source(
                    {"request_id": "abc-181", "status": 502},
                    {"req": "abc-181", "event": "TimeoutError", "line": 42, "file": path},
                )
                outcome = audit_candidate(
                    sources,
                    _external_rows(file_value=path),
                    profile="request",
                    query=QUERY,
                    external_mapping="external-jsonl-v1",
                )
                self.assertEqual(outcome.exit_code, 1, outcome.report.to_public_dict())

    def test_allowlisted_basename_does_not_authorize_directory_and_keeps_file_identities_separate(self):
        sources = _source(
            {"request_id": "abc-181", "status": 502},
            {"req": "abc-181", "event": "TimeoutError", "line": 42, "file": "/home/demo_user/app/client.py"},
        )
        outcome = audit_candidate(
            sources,
            _external_rows(file_value="client.py", extra={"file_id": "FILE_01"}),
            profile="request",
            query=QUERY,
            allowed_basenames={"client.py"},
            external_mapping="external-jsonl-v1",
        )
        self.assertEqual(outcome.exit_code, 0, outcome.report.to_public_dict())

        two_paths = read_sources(
            [
                paste_input(
                    '{"request_id":"a-1","status":502}\n{"req":"a-1","event":"TimeoutError","line":42,"file":"/one/client.py"}\n',
                    declared_kind=InputKind.REQUEST_JSONL,
                ),
                paste_input(
                    '{"request_id":"b-2","status":502}\n{"req":"b-2","event":"TimeoutError","line":43,"file":"/two/client.py"}\n',
                    declared_kind=InputKind.REQUEST_JSONL,
                ),
            ]
        )
        projected = project_sources(two_paths, profile="request", allowed_basenames={"client.py"})
        file_records = [record for record in projected.records if "file" in record.fields]
        self.assertEqual(len(file_records), 2)
        self.assertEqual({record.fields["file"] for record in file_records}, {"client.py"})
        self.assertEqual(len({record.fields["file_id"] for record in file_records}), 2)
        serialized = json.dumps([dict(record.fields) for record in file_records])
        self.assertNotIn("/one/", serialized)
        self.assertNotIn("/two/", serialized)

    def test_non_sensitive_cookie_object_members_remain_non_blocking(self):
        sources = _source(
            {"request_id": "abc-181", "status": 502, "cookie": {"sid": "COOKIE_PRIVATE_12345", "theme": "light"}},
            {"req": "abc-181", "event": "TimeoutError light", "line": 42},
        )
        candidate = _external_rows(extra={"event": "TimeoutError light"})
        outcome = audit_candidate(
            sources,
            candidate,
            profile="request",
            query=QUERY,
            external_mapping="external-jsonl-v1",
        )
        self.assertEqual(outcome.exit_code, 0, outcome.report.to_public_dict())

        safe_extra = audit_candidate(
            sources,
            _external_rows(extra={"event": "TimeoutError light", "theme": "light"}),
            profile="request",
            query=QUERY,
            external_mapping="external-jsonl-v1",
        )
        self.assertEqual(safe_extra.exit_code, 0, safe_extra.report.to_public_dict())

    def test_native_markdown_and_external_candidate_audits_use_actual_candidate_bytes(self):
        sources = _source(
            {"request_id": "abc-181", "status": 502, "authorization": "Bearer demoOnlyXYZ01234"},
            {"req": "abc-181", "event": "TimeoutError", "line": 42},
        )
        safe_sources = _source(
            {"request_id": "abc-181", "status": 502, "authorization": "DEMO_ONLY_NOT_A_CREDENTIAL"},
            {"req": "abc-181", "event": "TimeoutError", "line": 42},
        )
        for envelope in (EnvelopeFormat.JSONL, EnvelopeFormat.MARKDOWN):
            with self.subTest(envelope=envelope):
                safe = prepare_candidate(safe_sources, envelope_format=envelope, query=QUERY)
                self.assertEqual(safe.exit_code, 0, safe.report.to_public_dict())
                assert safe.snapshot is not None
                self.assertGreater(len(safe.snapshot.payload_bytes), 0)
                checked = audit_candidate(safe_sources, safe.snapshot.payload_bytes, profile="request", query=QUERY)
                self.assertEqual(checked.exit_code, 0)

        malicious = _external_rows(extra={"event": "TimeoutError using demoOnlyXYZ01234"})
        checked = audit_candidate(
            sources,
            malicious,
            profile="request",
            query=QUERY,
            external_mapping="external-jsonl-v1",
        )
        self.assertEqual(checked.exit_code, 1, checked.report.to_public_dict())
        self.assertNotIn("demoOnlyXYZ01234", json.dumps(checked.report.to_public_dict()))

    def test_desktop_changed_input_invalidates_passed_snapshot_before_copy_or_save(self):
        clipboard = _MemoryClipboard()
        controller = DesktopAppController(clipboard)
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "verified.md"
            try:
                controller.load_demo(run_verify=True)
                previous = controller.active_snapshot
                self.assertIsNotNone(previous)
                exact_previous_bytes = previous.payload_bytes
                self.assertTrue(controller.state.can_copy)

                controller.add_pasted_source(
                    '{"request_id":"abc-181","status":502,"authorization":"Bearer demoOnlyXYZ01234"}\n'
                    '{"req":"abc-181","event":"TimeoutError using demoOnlyXYZ01234","line":42}\n',
                    declared_kind=InputKind.REQUEST_JSONL,
                )
                self.assertFalse(controller.state.can_copy)
                self.assertFalse(controller.copy_verified_snapshot_detailed(confirmed=True).ok)
                self.assertFalse(controller.save_verified_snapshot(target, confirmed=True).ok)
                self.assertEqual(clipboard.writes, [])
                self.assertFalse(target.exists())
                self.assertGreater(len(exact_previous_bytes), 0)
            finally:
                controller.close()

    def test_unmapped_multi_source_input_reviews_and_illegal_candidate_errors(self):
        sources = read_sources(
            [
                paste_input(
                    '{"request_id":"a-181","status":502}\n{"req":"a-181","event":"TimeoutError","line":42}\n',
                    declared_kind=InputKind.REQUEST_JSONL,
                ),
                paste_input(
                    '{"request_id":"b-182","status":502}\n{"req":"b-182","event":"TimeoutError","line":43}\n',
                    declared_kind=InputKind.REQUEST_JSONL,
                ),
            ]
        )
        ambiguous = audit_candidate(sources, b"candidate prose without source coordinates", profile="request", query=QUERY)
        self.assertEqual(ambiguous.exit_code, 3, ambiguous.report.to_public_dict())
        invalid = audit_candidate(sources, b"\xff", profile="request", query=QUERY)
        self.assertEqual(invalid.exit_code, 2, invalid.report.to_public_dict())


if __name__ == "__main__":
    unittest.main()
