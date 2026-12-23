from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from traceveil.v2.candidate_parser import parse_external_candidate
from traceveil.v2.contracts import EnvelopeFormat, InputKind, LocalDiagnosticQuery, QueryKind
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.service import audit_candidate, prepare_candidate


def source(text: str):
    (item,) = read_sources([paste_input(text, declared_kind=InputKind.PYTHON_TRACEBACK)])
    return item


def query(*names: str):
    return LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset(names))


def jsonl_bytes(rows, *, unicode_values=(), escape_forward_slash=False):
    lines = []
    for row in rows:
        line = json.dumps(row, ensure_ascii=False, separators=(",", ":"))
        for value in unicode_values:
            encoded = json.dumps(value, ensure_ascii=False)
            escaped = '"' + "".join(f"\\u{ord(char):04x}" for char in value) + '"'
            if encoded in line:
                line = line.replace(encoded, escaped, 1)
        if escape_forward_slash:
            line = line.replace("/", "\\/")
        lines.append(line)
    return ("\n".join(lines) + "\n").encode("utf-8")


class V2202TracebackTests(unittest.TestCase):
    def setUp(self):
        self.src = source(
            "Traceback (most recent call last):\n"
            '  File "/srv/app.py", line 7, in load\n'
            "    import requests\n"
            "ModuleNotFoundError: No module named 'requests'\n"
        )

    def prepared(self, q=None):
        result = prepare_candidate([self.src], envelope_format=EnvelopeFormat.JSONL, query=q)
        self.assertEqual(result.exit_code, 0, result.report.to_public_dict())
        self.assertIsNotNone(result.snapshot)
        return result.snapshot.payload_bytes

    def test_source_restore_and_dynamic_field_rejected(self):
        payload = self.prepared(query("requests"))
        rows = [json.loads(line) for line in payload.decode().splitlines()]
        rows[1]["fields"]["code"] = "import private_lib"
        checked = audit_candidate([self.src], ("\n".join(json.dumps(x) for x in rows) + "\n").encode(), query=query("requests"))
        self.assertEqual(checked.exit_code, 1)
        self.assertNotIn("private_lib", checked.report.to_public_json())

    def test_order_file_identity_and_module_binding(self):
        payload = self.prepared(query("requests"))
        rows = [json.loads(line) for line in payload.decode().splitlines()]
        rows = [rows[0], rows[2], rows[1]]
        rows[1]["record"], rows[2]["record"] = 1, 2
        rows[2]["fields"]["file_id"] = "other-file"
        checked = audit_candidate([self.src], ("\n".join(json.dumps(x) for x in rows) + "\n").encode(), query=query("requests"))
        self.assertEqual(checked.exit_code, 1)

    def test_requests_numpy_distinction_and_review_boundaries(self):
        both = source(
            self.src.raw_text
            + "\nThe above exception was the direct cause of the following exception:\n"
            + 'Traceback (most recent call last):\n  File "/srv/other.py", line 9, in run\n'
            + "    import numpy\nModuleNotFoundError: No module named 'numpy'\n"
        )
        result = prepare_candidate([both], envelope_format=EnvelopeFormat.JSONL, query=query("requests", "numpy"))
        self.assertEqual(result.exit_code, 0, result.report.to_public_dict())
        records = parse_external_candidate(result.snapshot.payload_bytes).records
        self.assertEqual([r.fields.get("missing_module") for r in records if r.kind == "traceback_exception"], ["requests", "numpy"])
        for selected in (query(), query("numpy")):
            review = prepare_candidate([self.src], query=selected)
            self.assertEqual(review.exit_code, 3)
            self.assertIsNone(review.snapshot)

    def test_nonstandard_private_message_reviews_without_leak(self):
        private = source(
            'Traceback (most recent call last):\n  File "/srv/app.py", line 7, in load\n'
            "    import private_lib\nModuleNotFoundError: failed to load private_lib\n"
        )
        result = prepare_candidate([private], query=query("requests"))
        self.assertEqual(result.exit_code, 3)
        self.assertIsNone(result.snapshot)
        self.assertNotIn("private_lib", result.report.to_public_json())

    def test_empty_missing_module_names_review_without_snapshot(self):
        for message in (
            "ModuleNotFoundError: No module named ''",
            'ModuleNotFoundError: No module named ""',
            "ModuleNotFoundError: No module named '   '",
        ):
            with self.subTest(message=message):
                bad_source = source(
                    'Traceback (most recent call last):\n  File "/srv/app.py", line 7, in load\n'
                    f"{message}\n"
                )
                for selected in (query(), query("requests")):
                    result = prepare_candidate([bad_source], envelope_format=EnvelopeFormat.JSONL, query=selected)
                    self.assertEqual(result.exit_code, 3)
                    self.assertIsNone(result.snapshot)
                    self.assertNotIn("No module named", result.report.to_public_json())

    def test_empty_query_cli_reviews_without_creating_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source_path = root / "empty-module.txt"
            output_path = root / "candidate.jsonl"
            source_path.write_text(
                'Traceback (most recent call last):\n  File "/srv/app.py", line 7, in load\n'
                "ModuleNotFoundError: No module named ''\n",
                encoding="utf-8",
            )
            env = dict(os.environ)
            env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            env["PYTHONUTF8"] = "1"
            proc = subprocess.run(
                [sys.executable, "-B", "-m", "traceveil", "prepare", "--source", str(source_path),
                 "--kind", "python-traceback", "--query", "missing_module", "--format", "jsonl", "--out", str(output_path)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
            self.assertFalse(output_path.exists())
            self.assertNotIn("No module named", proc.stdout + proc.stderr)
            self.assertNotIn("AttributeError", proc.stdout + proc.stderr)

    def test_unknown_field_source_reflow_fails_but_harmless_field_reviews(self):
        payload = self.prepared()
        rows = [json.loads(line) for line in payload.decode().splitlines()]
        for key, value in (
            ("extra", {"nested": ["import requests"]}),
            ("note", [{"deep": {"line": "import requests"}}]),
            ("detail", "import requests"),
        ):
            with self.subTest(key=key):
                changed = json.loads(json.dumps(rows))
                changed[1]["fields"][key] = value
                forged = ("\n".join(json.dumps(row) for row in changed) + "\n").encode()
                checked = audit_candidate([self.src], forged)
                self.assertEqual(checked.exit_code, 1)
                self.assertNotIn("import requests", checked.report.to_public_json())

        rows[1]["fields"]["extra"] = "harmless synthetic note"
        harmless = ("\n".join(json.dumps(row) for row in rows) + "\n").encode()
        reviewed = audit_candidate([self.src], harmless)
        self.assertEqual(reviewed.exit_code, 3)

    def test_zero_width_source_reflow_fails_for_native_markdown_and_external_jsonl(self):
        canary = "SYNTH_ZERO_WIDTH_SOURCE_CANARY_31AC"
        source_text = (
            "Traceback (most recent call last):\n"
            '  File "/srv/app.py", line 7, in load\n'
            f'    write_value("{canary}")\n'
            "ValueError: harmless synthetic failure\n"
        )
        src = source(source_text)
        prepared = prepare_candidate([src], envelope_format=EnvelopeFormat.JSONL)
        self.assertEqual(prepared.exit_code, 0, prepared.report.to_public_dict())
        rows = [json.loads(line) for line in prepared.snapshot.payload_bytes.decode().splitlines()]
        raw_line = f'    write_value("{canary}")'
        zero_width_line = raw_line.replace("SOURCE", "SOU\u200bRCE")

        native_rows = json.loads(json.dumps(rows))
        next(row for row in native_rows if row.get("kind") == "traceback_frame")["fields"]["opaque_payload"] = zero_width_line
        native = audit_candidate([src], jsonl_bytes(native_rows))
        self.assertEqual(native.exit_code, 1, native.report.to_public_dict())
        self.assertNotIn(canary, native.report.to_public_json())

        markdown = prepare_candidate([src], envelope_format=EnvelopeFormat.MARKDOWN)
        markdown_rows = []
        for line in markdown.snapshot.payload_bytes.decode("utf-8").splitlines():
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                markdown_rows.append(line)
                continue
            if row.get("kind") == "traceback_frame":
                row["fields"]["opaque_payload"] = zero_width_line
                line = json.dumps(row, ensure_ascii=False, separators=(",", ":"))
            markdown_rows.append(line)
        markdown_result = audit_candidate([src], ("\n".join(markdown_rows) + "\n").encode("utf-8"))
        self.assertEqual(markdown_result.exit_code, 1, markdown_result.report.to_public_dict())
        self.assertNotIn(canary, markdown_result.report.to_public_json())

        external_rows = []
        for row in rows[1:]:
            external = {
                "source": row["source"],
                "record": row["record"],
                "type": "frame" if row["kind"] == "traceback_frame" else "exception",
                **row["fields"],
            }
            if row["kind"] == "traceback_frame":
                external["opaque_payload"] = zero_width_line
            external_rows.append(external)
        opaque_rows = json.loads(json.dumps(external_rows))
        next(row for row in opaque_rows if row["type"] == "frame")["opaque_payload"] = base64.b64encode(
            b"synthetic opaque traceback payload"
        ).decode("ascii")
        opaque_result = audit_candidate(
            [src], jsonl_bytes(opaque_rows), external_mapping="external-jsonl-v1"
        )
        self.assertEqual(opaque_result.exit_code, 3, opaque_result.report.to_public_dict())
        self.assertIn("unexpected_record_field", opaque_result.report.to_public_json())
        with tempfile.TemporaryDirectory(prefix="traceveil-external-opaque-") as directory:
            root = Path(directory)
            source_path = root / "traceback.txt"
            candidate_path = root / "candidate.jsonl"
            source_path.write_text(source_text, encoding="utf-8")
            candidate_path.write_bytes(jsonl_bytes(opaque_rows))
            environment = dict(os.environ)
            environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
            environment["PYTHONDONTWRITEBYTECODE"] = "1"
            process = subprocess.run(
                [
                    sys.executable, "-m", "traceveil", "audit", "--source", str(source_path),
                    "--kind", "python-traceback", "--candidate", str(candidate_path),
                    "--profile", "traceback", "--external-map", "external-jsonl-v1",
                ],
                cwd=root,
                env=environment,
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
                timeout=30,
            )
            self.assertEqual(process.returncode, 3, process.stdout + process.stderr)
            self.assertNotIn(base64.b64encode(b"synthetic opaque traceback payload").decode("ascii"), process.stdout)

        external_result = audit_candidate(
            [src], jsonl_bytes(external_rows), external_mapping="external-jsonl-v1"
        )
        self.assertEqual(external_result.exit_code, 1, external_result.report.to_public_dict())
        self.assertNotIn(canary, external_result.report.to_public_json())

    def test_decoded_jsonl_markdown_and_external_mapping_residual_boundary(self):
        source_code = 'payload = "https://synthetic.invalid/C:' + chr(92) + 'private' + chr(92) + 'SYNTHETIC_DELETED_SOURCE_CANARY_7Q4M"'
        exception_marker = "SYNTHETIC_DELETED_EXCEPTION_CANARY_4M7Q"
        src = source(
            'Traceback (most recent call last):\n  File "/srv/app.py", line 7, in load\n'
            f"    {source_code}\nValueError: {exception_marker}\n"
        )
        prepared = prepare_candidate([src], envelope_format=EnvelopeFormat.JSONL)
        self.assertEqual(prepared.exit_code, 0, prepared.report.to_public_dict())
        self.assertIsNotNone(prepared.snapshot)
        base_rows = [json.loads(line) for line in prepared.snapshot.payload_bytes.decode().splitlines()]

        def with_dynamic_value(rows, record_kind, value, key="note"):
            changed = json.loads(json.dumps(rows))
            row = next(item for item in changed if item.get("kind") == record_kind)
            row["fields"][key] = value
            return changed

        source_full_line = "    " + source_code
        cases = (
            ("quoted source line", with_dynamic_value(base_rows, "traceback_frame", {"nested": [source_full_line]}), ()),
            (
                "Unicode-escaped source line",
                with_dynamic_value(base_rows, "traceback_frame", [source_full_line]),
                (source_full_line,),
            ),
            (
                "quoted slash and backslash escapes",
                with_dynamic_value(base_rows, "traceback_frame", {"nested": [source_full_line]}),
                (),
            ),
            (
                "nested sensitive source literal substring",
                with_dynamic_value(base_rows, "traceback_frame", {"nested": ["prefix-CANARY_7Q4M-suffix"]}),
                (),
            ),
            (
                "nested deleted exception message substring",
                with_dynamic_value(base_rows, "traceback_exception", {"details": ["prefix-CANARY_4M7Q-suffix"]}),
                (),
            ),
            (
                "known exception message field",
                with_dynamic_value(base_rows, "traceback_exception", exception_marker, key="message"),
                (),
            ),
            (
                "known frame function field",
                with_dynamic_value(base_rows, "traceback_frame", "SYNTHETIC_DELETED_SOURCE_CANARY_7Q4M", key="function"),
                (),
            ),
            (
                "sensitive dynamic key",
                with_dynamic_value(base_rows, "traceback_frame", {"SYNTHETIC_DELETED_SOURCE_CANARY_7Q4M": "marker"}),
                (),
            ),
        )
        for label, changed_rows, escaped_values in cases:
            with self.subTest(label=label):
                checked = audit_candidate(
                    [src],
                    jsonl_bytes(
                        changed_rows,
                        unicode_values=escaped_values,
                        escape_forward_slash=label == "quoted slash and backslash escapes",
                    ),
                )
                self.assertEqual(checked.exit_code, 1, checked.report.to_public_dict())
                self.assertIn("traceback_source_code_residual", checked.report.to_public_json())
                self.assertNotIn("SYNTHETIC_DELETED", checked.report.to_public_json())

        harmless_rows = with_dynamic_value(base_rows, "traceback_frame", {"nested": ["benign_tag_123"]})
        harmless = audit_candidate([src], jsonl_bytes(harmless_rows))
        self.assertEqual(harmless.exit_code, 3, harmless.report.to_public_dict())
        self.assertIn("unexpected_record_field", harmless.report.to_public_json())
        self.assertNotIn("SYNTHETIC_DELETED", harmless.report.to_public_json())

        markdown = prepare_candidate([src], envelope_format=EnvelopeFormat.MARKDOWN)
        self.assertEqual(markdown.exit_code, 0, markdown.report.to_public_dict())
        markdown_lines = markdown.snapshot.payload_bytes.decode("utf-8").splitlines()
        mutated_markdown = []
        for line in markdown_lines:
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                mutated_markdown.append(line)
                continue
            if row.get("kind") == "traceback_frame":
                row["fields"]["note"] = {"nested": [source_full_line]}
                line = jsonl_bytes([row], unicode_values=(source_full_line,)).decode("utf-8").rstrip("\n")
            mutated_markdown.append(line)
        markdown_checked = audit_candidate([src], ("\n".join(mutated_markdown) + "\n").encode("utf-8"))
        self.assertEqual(markdown_checked.exit_code, 1, markdown_checked.report.to_public_dict())
        self.assertNotIn("SYNTHETIC_DELETED", markdown_checked.report.to_public_json())

        external_rows = []
        for row in base_rows:
            if "kind" not in row:
                continue
            external = {
                "source": row["source"],
                "record": row["record"],
                "type": "frame" if row["kind"] == "traceback_frame" else "exception",
            }
            external.update(row["fields"])
            external_rows.append(external)
        external_rows[0]["extra"] = {"deep": ["prefix-CANARY_7Q4M-suffix"]}
        external_bytes = jsonl_bytes(external_rows)
        external_checked = audit_candidate(
            [src], external_bytes, external_mapping="external-jsonl-v1"
        )
        self.assertEqual(external_checked.exit_code, 1, external_checked.report.to_public_dict())
        self.assertNotIn("SYNTHETIC_DELETED", external_checked.report.to_public_json())

    def test_bundle_indentation_preserves_checks_for_escaped_source_literals(self):
        marker = "SYNTHETIC_DELETED_CANARY_2730"
        src = source(
            'Traceback (most recent call last):\n  File "app.py", line 1, in run\n'
            f'    print("{marker}")\nValueError: dummy\n'
        )
        records = [
            {"type": "frame", "chain_index": 0, "frame_index": 1, "file": "alias", "line": 1, "function": "run"},
            {"type": "exception", "chain_index": 0, "relation": "primary", "exception_type": "ValueError"},
        ]
        escaped = "".join(f"\\u{ord(char):04x}" for char in marker)
        for indent in (None, 2):
            for label, note in (("clean", "benign"), ("value", {"detail": marker}), ("key", {marker: 1})):
                with self.subTest(indent=indent, label=label):
                    bundle = {"format": "external-bundle-v1", "records": records, "note": note}
                    payload = json.dumps(bundle, indent=indent).replace(marker, escaped).encode()
                    checked = audit_candidate([src], payload)
                    self.assertEqual(checked.exit_code, 0 if label == "clean" else 1, checked.report.to_public_dict())
                    if label != "clean":
                        self.assertIn("traceback_source_code_residual", checked.report.utility.reason_codes)
                        self.assertNotIn(marker, checked.report.to_public_json())

    def test_file_identity_rejects_conflicts_paths_and_cross_frame_alias_shifts(self):
        src = source(
            'Traceback (most recent call last):\n  File "/srv/app.py", line 7, in load\n'
            "    call()\nValueError: benign\n"
        )
        allowed = ("app.py",)
        prepared = prepare_candidate(
            [src], envelope_format=EnvelopeFormat.JSONL, allowed_basenames=allowed
        )
        self.assertEqual(prepared.exit_code, 0, prepared.report.to_public_dict())
        rows = [json.loads(line) for line in prepared.snapshot.payload_bytes.decode().splitlines()]
        frame_index = next(i for i, row in enumerate(rows) if row.get("kind") == "traceback_frame")
        frame = rows[frame_index]
        self.assertEqual(frame["fields"]["file"], "app.py")
        self.assertTrue(frame["fields"]["file_id"].startswith("tv_filename_"))

        changed = json.loads(json.dumps(rows))
        changed[frame_index]["fields"]["file"] = "different-source.py"
        conflict = audit_candidate([src], jsonl_bytes(changed), allowed_basenames=allowed)
        self.assertEqual(conflict.exit_code, 1, conflict.report.to_public_dict())
        self.assertIn("traceback_file_identity_conflict", conflict.report.to_public_json())

        for injected in ("relative/dir/same.py", "C:\\private\\same.py", "/private/same.py"):
            with self.subTest(injected=injected):
                changed = json.loads(json.dumps(rows))
                changed[frame_index]["fields"]["file"] = injected
                changed[frame_index]["fields"]["file_id"] = injected
                checked = audit_candidate([src], jsonl_bytes(changed), allowed_basenames=allowed)
                self.assertEqual(checked.exit_code, 1, checked.report.to_public_dict())
                self.assertIn("traceback_file_identity_conflict", checked.report.to_public_json())
                self.assertNotIn(injected, checked.report.to_public_json())

        alias_only = json.loads(json.dumps(rows))
        alias_frame = alias_only[frame_index]["fields"]
        alias_frame["file"] = alias_frame["file_id"]
        del alias_frame["file_id"]
        alias_checked = audit_candidate([src], jsonl_bytes(alias_only), allowed_basenames=allowed)
        self.assertEqual(alias_checked.exit_code, 0, alias_checked.report.to_public_dict())

        multi = source(
            'Traceback (most recent call last):\n'
            '  File "/srv/dirA/same.py", line 1, in a1\n    call()\n'
            '  File "/srv/dirA/same.py", line 2, in a2\n    call()\n'
            '  File "/srv/dirB/same.py", line 3, in b1\n    call()\n'
            '  File "/srv/dirB/same.py", line 4, in b2\n    call()\n'
            "ValueError: benign\n"
        )
        multi_prepared = prepare_candidate(
            [multi], envelope_format=EnvelopeFormat.JSONL, allowed_basenames=("same.py",)
        )
        self.assertEqual(multi_prepared.exit_code, 0, multi_prepared.report.to_public_dict())
        multi_rows = [json.loads(line) for line in multi_prepared.snapshot.payload_bytes.decode().splitlines()]
        frames = [row for row in multi_rows if row.get("kind") == "traceback_frame"]
        ids = [row["fields"]["file_id"] for row in frames]
        self.assertEqual(ids[0], ids[1])
        self.assertEqual(ids[2], ids[3])
        self.assertNotEqual(ids[0], ids[2])
        self.assertEqual(
            audit_candidate([multi], jsonl_bytes(multi_rows), allowed_basenames=("same.py",)).exit_code,
            0,
        )

        shifted = json.loads(json.dumps(multi_rows))
        shifted_frames = [row for row in shifted if row.get("kind") == "traceback_frame"]
        shifted_frames[1]["fields"]["file_id"] = ids[2]
        shifted_frames[3]["fields"]["file_id"] = ids[0]
        shifted_result = audit_candidate(
            [multi], jsonl_bytes(shifted), allowed_basenames=("same.py",)
        )
        self.assertEqual(shifted_result.exit_code, 1, shifted_result.report.to_public_dict())

    def test_large_repeat_is_bounded_review(self):
        huge = source(
            'Traceback (most recent call last):\n  File "/srv/app.py", line 7, in load\n'
            "  [Previous line repeated 1000000 more times]\nValueError: synthetic\n"
        )
        start = time.perf_counter()
        result = prepare_candidate([huge])
        elapsed = time.perf_counter() - start
        self.assertEqual(result.exit_code, 3)
        self.assertIsNone(result.snapshot)
        self.assertLess(elapsed, 5.0)


if __name__ == "__main__":
    unittest.main()
