"""V21-03-04 desktop-local clue and query isolation regressions."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from traceveil.v2.contracts import InputKind, LocalDiagnosticQuery, QueryKind, RecordKind
from traceveil.v2.desktop_app import DesktopAppController, create_tk_desktop_app
from traceveil.v2.service import audit_candidate


class _Clipboard:
    def __init__(self) -> None:
        self.writes: list[str] = []
        self.read_attempts = 0

    def write_text(self, text: str) -> None:
        self.writes.append(text)

    def read_text(self) -> str:
        self.read_attempts += 1
        raise AssertionError("startup clipboard reads are forbidden")


def _walk(widget):
    for child in widget.winfo_children():
        yield child
        yield from _walk(child)


def _rewrite_candidate_jsonl(payload: bytes, rewrite) -> bytes:
    """Rewrite embedded JSONL records while retaining the share envelope."""
    lines = payload.decode("utf-8").splitlines(keepends=True)
    rewritten = []
    for line in lines:
        ending = "\n" if line.endswith("\n") else ""
        body = line[:-1] if ending else line
        try:
            value = json.loads(body)
        except (ValueError, TypeError):
            rewritten.append(line)
            continue
        if type(value) is not dict:
            rewritten.append(line)
            continue
        updated = rewrite(value)
        rewritten.append(json.dumps(updated, ensure_ascii=False, separators=(",", ":")) + ending)
    return "".join(rewritten).encode("utf-8")


class V210304DesktopClueTests(unittest.TestCase):
    def _open_tk(self, **kwargs):
        try:
            import tkinter as tk
        except Exception as exc:
            self.skipTest(str(exc))
        try:
            root, controller = create_tk_desktop_app(clipboard=kwargs.pop("clipboard", _Clipboard()), withdraw=True, **kwargs)
        except tk.TclError as exc:
            self.skipTest(str(exc))
        root.update()
        return root, controller

    @staticmethod
    def _widgets(root):
        widgets = list(_walk(root))
        buttons = {str(w.cget("text")): w for w in widgets if w.winfo_class() == "TButton"}
        entries = [w for w in widgets if w.winfo_class() == "TEntry"]
        combos = [w for w in widgets if w.winfo_class() == "TCombobox"]
        texts = [w for w in widgets if w.winfo_class() == "Text"]
        labels = [str(w.cget("text")) for w in widgets if w.winfo_class() in ("TLabel", "Label")]
        return widgets, buttons, entries, combos, texts, labels

    def test_default_demo_keeps_legacy_query_and_exposes_http_clues_locally(self):
        clip = _Clipboard()
        controller = DesktopAppController(clip)
        state = controller.load_demo(run_verify=True)
        self.assertEqual(controller.query.kind, QueryKind.DEFAULT)
        self.assertTrue(state.can_copy)
        self.assertTrue(any("来源 2" in clue and "42" in clue for clue in state.retained_clues))
        self.assertFalse(any("88" in clue for clue in state.retained_clues))
        outcome = controller.audit_external_candidate(controller.active_snapshot.payload_bytes)
        self.assertEqual(outcome.exit_code, 0, outcome.report.to_public_dict())
        self.assertTrue(controller.state.can_copy)
        self.assertEqual(clip.read_attempts, 0)

    def test_http_clues_exclude_linked_non_target_status_and_diff_uses_raw_sources(self):
        controller = DesktopAppController(_Clipboard())
        controller.add_pasted_source(
            '{"request_id":"a","status":504}\n'
            '{"request_id":"a","status":200,"event":"OK","line":88}\n'
            '{"request_id":"a","event":"Timeout","line":42}\n',
            declared_kind=InputKind.REQUEST_JSONL,
        )
        controller.set_http_status(504)
        self.assertEqual(controller.run_prepare_sync().exit_code, 0)
        self.assertTrue(any("第 42 行" in clue for clue in controller.state.retained_clues))
        self.assertFalse(any("第 88 行" in clue for clue in controller.state.retained_clues))

        approved_payload = controller.active_snapshot.payload_bytes
        controller.set_http_status(504)
        self.assertIsNone(controller.active_snapshot)
        bad = approved_payload.replace(b'"line":42', b'"line":99')
        result = controller.audit_external_candidate(bad)
        self.assertEqual(result.exit_code, 1)
        self.assertIn("99", controller.state.first_difference)
        self.assertIn("42", controller.state.first_difference)
        self.assertFalse(controller.state.can_copy)
        self.assertEqual(controller.state.preview_text, "")

    def test_single_request_record_retains_its_physical_line(self):
        controller = DesktopAppController(_Clipboard())
        controller.load_demo(run_verify=True)
        snapshot = controller.active_snapshot
        self.assertIsNotNone(snapshot)
        controller._query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=502)
        record = SimpleNamespace(
            kind=RecordKind.REQUEST_RECORD,
            source=1,
            fields={"request": "safe-alias", "status": 502, "event": "BadGateway", "line": 42},
        )
        parsed = SimpleNamespace(records=[record])
        with patch("traceveil.v2.desktop_app.parse_candidate_bytes", return_value=parsed), patch.object(
            type(controller._session), "is_snapshot_valid", return_value=True
        ):
            state = controller._build_state(
                banner="test",
                report=controller._session.last_report,
                snapshot=snapshot,
            )
        self.assertTrue(any("来源 1" in clue and "42" in clue and "BadGateway" in clue for clue in state.retained_clues))

    def test_alias_mismatch_locates_candidate_88_and_expected_42(self):
        controller = DesktopAppController(_Clipboard())
        state = controller.load_demo(run_verify=True)
        self.assertEqual(state.exit_code, 0)
        source_two_records = []

        def swap_app_aliases(value):
            if value.get("source") == 2 and value.get("kind") == "request_app":
                source_two_records.append(value)
            return value

        # First pass identifies the two app aliases, then a second pass swaps them.
        _rewrite_candidate_jsonl(controller.active_snapshot.payload_bytes, swap_app_aliases)
        aliases = [record["fields"]["request"] for record in source_two_records]
        self.assertEqual(len(aliases), 2)
        replacements = {aliases[0]: aliases[1], aliases[1]: aliases[0]}

        def rewrite(value):
            if value.get("source") == 2 and value.get("kind") == "request_app":
                value["fields"]["request"] = replacements[value["fields"]["request"]]
            return value

        bad = _rewrite_candidate_jsonl(controller.active_snapshot.payload_bytes, rewrite)
        result = controller.audit_external_candidate(bad)
        self.assertEqual(result.exit_code, 1)
        self.assertIn("88", controller.state.first_difference)
        self.assertIn("42", controller.state.first_difference)
        self.assertFalse(controller.state.can_copy)
        self.assertEqual(controller.state.preview_text, "")

    def test_privacy_only_external_candidate_reports_privacy_difference(self):
        controller = DesktopAppController(_Clipboard())
        state = controller.load_demo(run_verify=True)
        self.assertEqual(state.exit_code, 0)

        def leak_question(value):
            if "question" in value:
                value["question"] = "please inspect request r-17"
            return value

        bad = _rewrite_candidate_jsonl(controller.active_snapshot.payload_bytes, leak_question)
        result = controller.audit_external_candidate(bad)
        self.assertEqual(result.exit_code, 1)
        self.assertIn("隐私残留", controller.state.first_difference)
        self.assertNotIn("第 42 行不对", controller.state.first_difference)
        self.assertFalse(controller.state.can_copy)
        self.assertEqual(controller.state.preview_text, "")

    def test_http_status_change_revokes_snapshot_and_review_has_next_step(self):
        clip = _Clipboard()
        controller = DesktopAppController(clip)
        controller.add_pasted_source(
            '{"request_id":"a","status":504}\n'
            '{"request_id":"a","event":"Timeout","line":42}\n',
            declared_kind=InputKind.REQUEST_JSONL,
        )
        controller.set_http_status(504)
        self.assertEqual(controller.run_prepare_sync().exit_code, 0)
        self.assertTrue(controller.state.can_copy)
        controller.set_http_status(502)
        self.assertFalse(controller.state.can_copy)
        self.assertEqual(controller.run_prepare_sync().exit_code, 3)
        self.assertIn("状态码", controller.state.next_step_guidance)
        controller.set_http_status(504)
        self.assertEqual(controller.run_prepare_sync().exit_code, 0)

    def test_invalid_local_conditions_revoke_export(self):
        controller = DesktopAppController(_Clipboard())
        controller.add_pasted_source("status=504 error=TimeoutError line=42\n", declared_kind=InputKind.TERMINAL_TEXT)
        self.assertEqual(controller.run_prepare_sync().exit_code, 0)
        controller.set_http_status(99)
        self.assertFalse(controller.state.can_copy)
        self.assertIn("状态码无效", controller.state.status_banner)
        status_token, status_worker = controller.begin_prepare_task()
        invalid_status_task = status_worker()
        self.assertNotEqual(invalid_status_task.exit_code, 0)
        self.assertTrue(controller.apply_prepare_result(status_token, invalid_status_task))
        self.assertIsNone(controller.active_snapshot)
        self.assertFalse(controller.state.can_copy)
        invalid_status = controller.run_prepare_sync()
        self.assertNotEqual(invalid_status.exit_code, 0)
        self.assertIsNone(controller.active_snapshot)
        controller.load_demo(run_verify=True)
        controller.set_allowed_modules(["bad-name"])
        self.assertFalse(controller.state.can_copy)
        self.assertIn("模块名无效", controller.state.status_banner)
        module_token, module_worker = controller.begin_prepare_task()
        invalid_module_task = module_worker()
        self.assertNotEqual(invalid_module_task.exit_code, 0)
        self.assertTrue(controller.apply_prepare_result(module_token, invalid_module_task))
        self.assertIsNone(controller.active_snapshot)
        self.assertFalse(controller.state.can_copy)
        invalid_modules = controller.run_prepare_sync()
        self.assertNotEqual(invalid_modules.exit_code, 0)
        self.assertIsNone(controller.active_snapshot)

    def test_missing_module_authorization_and_revoke(self):
        controller = DesktopAppController(_Clipboard())
        controller.set_input_kind(InputKind.PYTHON_TRACEBACK)
        controller.add_pasted_source(
            "Traceback (most recent call last):\n"
            "  File \"/tmp/app.py\", line 4, in <module>\n"
            "ModuleNotFoundError: No module named 'requests'\n",
            declared_kind=InputKind.PYTHON_TRACEBACK,
        )
        controller.set_allowed_modules(["requests"])
        self.assertEqual(controller.run_prepare_sync().exit_code, 0)
        self.assertTrue(any("requests" in clue and "4" in clue for clue in controller.state.retained_clues))
        controller.set_allowed_modules([])
        self.assertFalse(controller.state.can_copy)
        self.assertEqual(controller.run_prepare_sync().exit_code, 3)
        self.assertTrue(controller.state.next_step_guidance)

    def test_external_candidate_failure_is_local_and_never_exportable(self):
        controller = DesktopAppController(_Clipboard())
        controller.add_pasted_source(
            '{"request_id":"a","status":504}\n'
            '{"request_id":"a","event":"Timeout","line":42}\n',
            declared_kind=InputKind.REQUEST_JSONL,
        )
        controller.set_http_status(504)
        self.assertEqual(controller.run_prepare_sync().exit_code, 0)
        payload = controller.active_snapshot.payload_bytes
        bad = payload.replace(b'"line":42', b'"line":88')
        audit = controller.audit_external_candidate(bad)
        self.assertNotEqual(audit.exit_code, 0)
        self.assertIn("88", controller.state.first_difference)
        self.assertFalse(controller.state.can_copy)
        self.assertEqual(controller.state.preview_text, "")

    def test_clear_resets_query_and_export(self):
        controller = DesktopAppController(_Clipboard())
        controller.set_http_status(502)
        controller.clear()
        self.assertEqual(controller.query.kind, QueryKind.DEFAULT)
        self.assertEqual(controller.state.query_mode, "default")
        self.assertFalse(controller.state.can_copy)
        self.assertEqual(controller.state.preview_text, "")

    def test_tk_surface_has_query_label_and_two_text_widgets(self):
        clip = _Clipboard()
        root, controller = self._open_tk(clipboard=clip)
        try:
            widgets, buttons, entries, combos, texts, labels = self._widgets(root)
            self.assertEqual(len(texts), 2)
            self.assertGreaterEqual(len(entries), 1)
            self.assertIn("我要排查什么", " ".join(labels))
            self.assertEqual(entries[0].get(), controller.state.question_text)
            self.assertTrue(buttons["复制已验快照"].instate(["disabled"]))
            self.assertTrue(buttons["另存已验文件"].instate(["disabled"]))
            self.assertTrue(any("HTTP 状态排查" in str(combo.cget("values")) for combo in combos))
            self.assertEqual(clip.read_attempts, 0)
        finally:
            controller.close()
            root.destroy()

    def test_real_tk_http_controls_invalidate_and_restore_verified_preview_save(self):
        clip = _Clipboard()
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "candidate.md"
            root, controller = self._open_tk(clipboard=clip, save_picker=lambda: target)
            try:
                widgets, buttons, entries, combos, texts, _labels = self._widgets(root)
                source_text, preview_text = texts
                source_text.insert("1.0", '{"request_id":"a","status":504}\n{"request_id":"a","event":"Timeout","line":42}\n')
                root.update()
                query_combo = next(combo for combo in combos if "http_status" in tuple(combo.cget("values")) or "HTTP 状态排查" in tuple(combo.cget("values")))
                query_combo.set("HTTP 状态排查")
                query_combo.event_generate("<<ComboboxSelected>>")
                root.update()
                status_entry = entries[1]
                modules_entry = entries[2]
                self.assertEqual(controller.run_prepare_sync().exit_code, 0)
                root.update()
                self.assertTrue(any("来源 1" in clue and "42" in clue for clue in controller.state.retained_clues))
                preview = controller.state.preview_text
                buttons["复制已验快照"].invoke()
                buttons["另存已验文件"].invoke()
                root.update()
                self.assertEqual(preview_text.get("1.0", "end-1c").encode("utf-8"), preview.encode("utf-8"))
                self.assertEqual(clip.writes[-1].encode("utf-8"), preview.encode("utf-8"))
                self.assertEqual(target.read_bytes(), preview.encode("utf-8"))
                env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"), PYTHONDONTWRITEBYTECODE="1")
                source_file = Path(tmp) / "source.jsonl"
                source_file.write_text('{"request_id":"a","status":504}\n{"request_id":"a","event":"Timeout","line":42}\n', encoding="utf-8")
                audited = subprocess.run(
                    [sys.executable, "-m", "traceveil", "audit", "--source", str(source_file), "--kind", "request-jsonl", "--candidate", str(target), "--query", "http_status", "--status", "504", "--profile", "request"],
                    env=env, capture_output=True, text=True,
                )
                self.assertEqual(audited.returncode, 0, audited.stdout + audited.stderr)

                status_entry.delete(0, "end")
                status_entry.insert(0, "502")
                root.update()
                self.assertFalse(controller.state.can_copy)
                self.assertIsNone(controller.active_snapshot)
                self.assertTrue(buttons["复制已验快照"].instate(["disabled"]))
                self.assertTrue(buttons["另存已验文件"].instate(["disabled"]))
                writes_before_invalid_copy = len(clip.writes)
                buttons["复制已验快照"].invoke()
                self.assertEqual(len(clip.writes), writes_before_invalid_copy)
                self.assertEqual(controller.run_prepare_sync().exit_code, 3)
                self.assertTrue(controller.state.next_step_guidance)
                status_entry.delete(0, "end")
                status_entry.insert(0, "99")
                root.update()
                self.assertFalse(controller.state.can_save)
                self.assertIn("无效", controller.state.status_banner)
                self.assertNotEqual(controller.run_prepare_sync().exit_code, 0)
                self.assertIsNone(controller.active_snapshot)
                status_entry.delete(0, "end")
                status_entry.insert(0, "abc")
                root.update()
                self.assertFalse(controller.state.can_copy)
                self.assertIn("无效", controller.state.status_banner)
                self.assertNotEqual(controller.run_prepare_sync().exit_code, 0)
                self.assertIsNone(controller.active_snapshot)
            finally:
                controller.close()
                root.destroy()

    def test_real_tk_async_stale_result_and_reopened_window_start_clean(self):
        root, controller = self._open_tk()
        try:
            controller.load_demo(run_verify=False)
            old_token, old_worker = controller.begin_prepare_task()
            old_result = old_worker()
            controller.edit_question("newer condition")
            new_token, new_worker = controller.begin_prepare_task()
            new_result = new_worker()
            self.assertTrue(controller.apply_prepare_result(new_token, new_result))
            self.assertFalse(controller.apply_prepare_result(old_token, old_result))
            self.assertTrue(controller.state.can_copy)
            controller.clear()
            self.assertEqual(controller.query.kind, QueryKind.DEFAULT)
            controller.close()
        finally:
            try:
                root.destroy()
            except Exception:
                pass
        reopened, fresh = self._open_tk()
        try:
            self.assertEqual(fresh.query.kind, QueryKind.DEFAULT)
            self.assertFalse(fresh.state.can_copy)
            self.assertEqual(fresh.state.preview_text, "")
        finally:
            fresh.close()
            reopened.destroy()

    def test_real_tk_missing_module_entry_authorize_then_revoke(self):
        clip = _Clipboard()
        root, controller = self._open_tk(clipboard=clip)
        try:
            widgets, buttons, entries, combos, texts, _labels = self._widgets(root)
            source_text = texts[0]
            source_text.insert(
                "1.0",
                "Traceback (most recent call last):\n"
                "  File \"/tmp/app.py\", line 4, in <module>\n"
                "ModuleNotFoundError: No module named 'requests'\n",
            )
            root.update()
            query_combo = next(combo for combo in combos if "Python 缺包排查" in tuple(combo.cget("values")))
            query_combo.set("Python 缺包排查")
            query_combo.event_generate("<<ComboboxSelected>>")
            root.update()
            modules_entry = entries[2]
            modules_entry.insert(0, "requests")
            root.update()
            self.assertEqual(controller.query.kind, QueryKind.MISSING_MODULE)
            self.assertEqual(controller.run_prepare_sync().exit_code, 0)
            self.assertTrue(any("requests" in clue and "4" in clue for clue in controller.state.retained_clues))
            with tempfile.TemporaryDirectory() as tmp:
                source_file = Path(tmp) / "traceback.txt"
                candidate_file = Path(tmp) / "candidate.md"
                source_file.write_text(controller.state.active_raw_text, encoding="utf-8")
                candidate_file.write_bytes(controller.state.preview_text.encode("utf-8"))
                env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"), PYTHONDONTWRITEBYTECODE="1")
                audited = subprocess.run(
                    [sys.executable, "-m", "traceveil", "audit", "--source", str(source_file), "--kind", "python-traceback", "--candidate", str(candidate_file), "--query", "missing_module", "--allow-module", "requests"],
                    env=env, capture_output=True, text=True,
                )
                self.assertEqual(audited.returncode, 0, audited.stdout + audited.stderr)
            writes_before_revoke = len(clip.writes)
            modules_entry.delete(0, "end")
            root.update()
            self.assertFalse(controller.state.can_copy)
            self.assertIsNone(controller.active_snapshot)
            self.assertTrue(buttons["另存已验文件"].instate(["disabled"]))
            buttons["复制已验快照"].invoke()
            self.assertEqual(len(clip.writes), writes_before_revoke)
            self.assertEqual(controller.run_prepare_sync().exit_code, 3)
            self.assertTrue(controller.state.next_step_guidance)
            buttons["清空"].invoke()
            root.update()
            self.assertEqual(controller.query.kind, QueryKind.DEFAULT)
            self.assertEqual(entries[1].get(), "504")
            self.assertEqual(entries[2].get(), "")
        finally:
            controller.close()
            root.destroy()

    def test_external_candidate_error_displays_only_local_difference(self):
        controller = DesktopAppController(_Clipboard())
        controller.add_pasted_source(
            '{"request_id":"a","status":504}\n'
            '{"request_id":"a","event":"Timeout","line":42}\n',
            declared_kind=InputKind.REQUEST_JSONL,
        )
        controller.set_http_status(504)
        self.assertEqual(controller.run_prepare_sync().exit_code, 0)
        approved = controller.active_snapshot
        original_preview = controller.state.preview_text
        result = controller.audit_external_candidate(approved.payload_bytes.replace(b'"line":42', b'"line":88'))
        self.assertEqual(result.exit_code, 1)
        self.assertIn("88", controller.state.first_difference)
        self.assertIsNone(controller.active_snapshot)
        self.assertEqual(controller.state.preview_text, "")
        self.assertFalse(controller.state.can_copy)
        self.assertNotIn("88", controller.state.preview_text)


if __name__ == "__main__":
    unittest.main()
