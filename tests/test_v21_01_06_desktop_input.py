"""V21-01-06 bounded desktop input and control regression tests."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest import mock

from traceveil.v2.contracts import InputKind, MAX_LINE_BYTES
from traceveil.v2.demo_sample import BUNDLED_CASE504_DIR
from traceveil.v2.desktop_app import DesktopAppController, create_tk_desktop_app


class _Clipboard:
    def __init__(self) -> None:
        self.writes: list[str] = []

    def write_text(self, text: str) -> None:
        self.writes.append(text)


class _Picker:
    def __init__(self, paths: list[Path]) -> None:
        self.paths = paths
        self.calls = 0

    def pick_files(self):
        self.calls += 1
        return list(self.paths)


class V210106DesktopInputTests(unittest.TestCase):
    def test_select_files_uses_bounded_ingest_without_path_read_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = []
            for index in range(2):
                path = root / f"source-{index}.jsonl"
                path.write_bytes(b'{"request_id":"r-1","status":504}\n')
                paths.append(path)
            controller = DesktopAppController(_Clipboard(), file_picker=_Picker(paths))
            with mock.patch.object(Path, "read_text", side_effect=AssertionError("read_text forbidden")):
                state = controller.select_explicit_files(
                    declared_kinds=[InputKind.REQUEST_JSONL, InputKind.REQUEST_JSONL]
                )
            self.assertEqual(len(state.source_labels), 2)
            self.assertFalse(state.can_copy)
            self.assertEqual(state.source_kinds, (InputKind.REQUEST_JSONL, InputKind.REQUEST_JSONL))

    def test_invalid_utf8_six_files_and_oversized_inputs_are_safe_and_clear_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = root / "bad.bin"
            bad.write_bytes(b"\xff\xfe")
            controller = DesktopAppController(_Clipboard(), file_picker=_Picker([bad]))
            state = controller.select_explicit_files()
            self.assertEqual(state.source_labels, ())
            self.assertFalse(state.can_copy)
            self.assertIn("来源 1", state.status_banner)
            self.assertIn("invalid_utf8", state.status_banner)

            six = []
            for index in range(6):
                path = root / f"six-{index}.txt"
                path.write_bytes(b"ok\n")
                six.append(path)
            controller = DesktopAppController(_Clipboard(), file_picker=_Picker(six))
            state = controller.select_explicit_files()
            self.assertEqual(state.source_labels, ())
            self.assertIn("source_limit_exceeded", state.status_banner)

            # Two lines just over 2 MiB total stay below the single-line limit.
            large = root / "large.txt"
            line = b"x" * MAX_LINE_BYTES
            large.write_bytes(line + b"\n" + line + b"\n")
            controller = DesktopAppController(_Clipboard(), file_picker=_Picker([large]))
            state = controller.select_explicit_files()
            self.assertEqual(state.source_labels, ())
            self.assertIn("input_limit_exceeded", state.status_banner)

            controller = DesktopAppController(_Clipboard())
            state = controller.add_pasted_source("x" * (MAX_LINE_BYTES + 1))
            self.assertEqual(state.source_labels, ())
            self.assertIn("line_limit_exceeded", state.status_banner)
            self.assertFalse(state.can_copy)

    def test_five_files_succeed_and_cancel_has_no_side_effect(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = []
            for index in range(5):
                path = root / f"five-{index}.txt"
                path.write_bytes(b"status=504 error=TimeoutError line=42\n")
                paths.append(path)
            picker = _Picker(paths)
            controller = DesktopAppController(_Clipboard(), file_picker=picker)
            state = controller.select_explicit_files(
                declared_kinds=[InputKind.TERMINAL_TEXT] * 5
            )
            self.assertEqual(len(state.source_labels), 5)
            before = controller.state

            picker.paths = []
            after = controller.select_explicit_files()
            self.assertEqual(after.source_labels, before.source_labels)
            self.assertEqual(after.input_revision, before.input_revision)
            self.assertEqual(picker.calls, 2)

    def test_deep_unknown_text_guess_does_not_raise_or_keep_old_demo_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            deep = root / "deep.txt"
            deep.write_text("[" * 1500 + "0" + "]" * 1500, encoding="utf-8")
            controller = DesktopAppController(
                _Clipboard(), file_picker=_Picker([deep])
            )
            controller.load_demo()
            self.assertTrue(controller.state.can_copy)
            state = controller.select_explicit_files()
            self.assertEqual(state.source_labels, ("已选来源 1",))
            self.assertFalse(state.can_copy)
            self.assertFalse(controller.session.synthetic_demo)

    def test_switching_from_demo_to_real_file_clears_demo_policy_and_question(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "real.txt"
            path.write_text("status=504 error=TimeoutError line=42\n", encoding="utf-8")
            controller = DesktopAppController(
                _Clipboard(), file_picker=_Picker([path])
            )
            controller.load_demo()
            state = controller.select_explicit_files(
                declared_kinds=[InputKind.TERMINAL_TEXT]
            )
            self.assertFalse(controller.session.synthetic_demo)
            self.assertEqual(controller.session.question, "")
            self.assertEqual(controller.session.allowed_basenames, frozenset())
            self.assertEqual(state.source_labels, ("已选来源 1",))

    def test_editing_or_removing_demo_sources_drops_demo_only_filename_allowance(self):
        traceback = (
            "Traceback (most recent call last):\n"
            '  File "/tmp/client.py", line 1, in <module>\n'
            "    run()\n"
            "ValueError: boom\n"
        )
        controller = DesktopAppController(_Clipboard())
        controller.load_demo(run_verify=False)
        controller.remove_source(1)
        controller.remove_source(0)
        controller.add_pasted_source(traceback, declared_kind=InputKind.PYTHON_TRACEBACK)
        self.assertFalse(controller.session.synthetic_demo)
        self.assertEqual(controller.session.allowed_basenames, frozenset())
        self.assertEqual(controller.session.question, "")
        self.assertEqual(controller.run_prepare_sync().exit_code, 0)
        self.assertNotIn("client.py", controller.state.preview_text)

        controller.load_demo(run_verify=False)
        app = '{"req":"r-17","event":"TimeoutError","line":42,"file":"/tmp/client.py"}\n'
        controller.edit_source(1, app)
        self.assertFalse(controller.session.synthetic_demo)
        self.assertEqual(controller.session.allowed_basenames, frozenset())
        self.assertEqual(controller.session.question, "")
        outcome = controller.run_prepare_sync()
        self.assertTrue(outcome.approved, outcome.report.to_public_json())
        self.assertNotIn("client.py", outcome.snapshot.to_text())

    def test_direct_session_clear_refreshes_attached_view_before_state_is_read(self):
        class View:
            state = None

            def render(self, state):
                self.state = state

        view = View()
        controller = DesktopAppController(_Clipboard(), view=view)
        controller.load_demo()
        controller.set_raw_view_visible(True)
        self.assertTrue(view.state.can_save)
        controller.session.clear()
        self.assertFalse(view.state.source_labels)
        self.assertFalse(view.state.active_raw_text or view.state.preview_text)
        self.assertFalse(view.state.can_copy or view.state.can_save)

    def test_empty_window_traceback_input_verifies_without_demo(self):
        controller = DesktopAppController(_Clipboard())
        controller.set_input_kind(InputKind.PYTHON_TRACEBACK)
        state = controller.add_pasted_source(
            'Traceback (most recent call last):\n'
            '  File "/tmp/app.py", line 1, in <module>\n'
            '    run()\n'
            'ValueError: boom\n',
            declared_kind=InputKind.PYTHON_TRACEBACK,
        )
        self.assertEqual(state.source_kinds, (InputKind.PYTHON_TRACEBACK,))
        outcome = controller.run_prepare_sync()
        self.assertEqual(outcome.exit_code, 0)
        self.assertTrue(controller.state.can_copy)

    def test_type_change_remove_and_source_switch_revoke_approval(self):
        controller = DesktopAppController(_Clipboard())
        controller.add_pasted_source("status=504 error=TimeoutError line=42\n")
        self.assertEqual(controller.run_prepare_sync().exit_code, 0)
        self.assertTrue(controller.state.can_copy)
        self.assertFalse(controller.set_input_kind(InputKind.REQUEST_JSONL).can_copy)
        controller.add_pasted_source("status=200 error=RetryOK line=88\n")
        self.assertEqual(len(controller.state.source_labels), 2)
        self.assertFalse(controller.select_source(1).can_copy)
        self.assertEqual(len(controller.remove_source(1).source_labels), 1)
        self.assertFalse(controller.state.can_copy)

    def test_tk_controls_keep_legacy_shape_and_expose_new_controls(self):
        try:
            import tkinter as tk
            from tkinter import ttk
        except Exception as exc:  # pragma: no cover
            self.skipTest(str(exc))
        try:
            root, controller = create_tk_desktop_app(clipboard=_Clipboard(), withdraw=True)
        except tk.TclError as exc:  # pragma: no cover
            self.skipTest(str(exc))
        try:
            texts = []
            entries = []
            combos = []
            lists = []
            buttons = []

            def walk(widget):
                for child in widget.winfo_children():
                    if isinstance(child, tk.Text):
                        texts.append(child)
                    if isinstance(child, ttk.Entry):
                        entries.append(child)
                    if isinstance(child, ttk.Combobox):
                        combos.append(child)
                    if isinstance(child, tk.Listbox):
                        lists.append(child)
                    if isinstance(child, ttk.Button):
                        buttons.append(child.cget("text"))
                    walk(child)

            walk(root)
            self.assertEqual(len(texts), 2)
            self.assertGreaterEqual(len(entries), 1)
            self.assertGreaterEqual(len(combos), 1)
            self.assertGreaterEqual(len(lists), 1)
            for label in ("加载 504 合成示例", "重新核验", "按需查看/隐藏原文", "复制已验快照", "清空"):
                self.assertIn(label, buttons)
        finally:
            try:
                controller.close()
                root.destroy()
            except Exception:
                pass

    def test_tk_select_files_button_uses_picker_and_updates_source_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            root_dir = Path(tmp)
            paths = []
            for index in range(2):
                path = root_dir / f"button-{index}.jsonl"
                path.write_bytes(b'{"request_id":"r-1","status":504}\n')
                paths.append(path)
            picker = _Picker(paths)
            try:
                import tkinter as tk
                from tkinter import ttk
            except Exception as exc:  # pragma: no cover
                self.skipTest(str(exc))
            try:
                root, controller = create_tk_desktop_app(
                    clipboard=_Clipboard(), file_picker=picker, withdraw=True
                )
            except tk.TclError as exc:  # pragma: no cover
                self.skipTest(str(exc))
            try:
                buttons = []

                def walk(widget):
                    for child in widget.winfo_children():
                        if isinstance(child, ttk.Button):
                            buttons.append(child)
                        walk(child)

                walk(root)
                chosen = next(button for button in buttons if button.cget("text") == "选择文件")
                chosen.invoke()
                root.update_idletasks()
                self.assertEqual(picker.calls, 1)
                self.assertEqual(len(controller.state.source_labels), 2)
            finally:
                try:
                    controller.close()
                    root.destroy()
                except Exception:
                    pass

    def test_tk_empty_window_oversized_paste_is_handled_inside_callback(self):
        try:
            import tkinter as tk
        except Exception as exc:  # pragma: no cover
            self.skipTest(str(exc))
        try:
            root, controller = create_tk_desktop_app(clipboard=_Clipboard(), withdraw=True)
        except tk.TclError as exc:  # pragma: no cover
            self.skipTest(str(exc))
        try:
            texts = []

            def walk(widget):
                for child in widget.winfo_children():
                    if isinstance(child, tk.Text):
                        texts.append(child)
                    walk(child)

            walk(root)
            texts[0].insert("1.0", "x" * (MAX_LINE_BYTES + 1))
            root.update()
            self.assertEqual(controller.state.source_labels, ())
            self.assertFalse(controller.state.can_copy)
            self.assertIn("line_limit_exceeded", controller.state.status_banner)
        finally:
            try:
                controller.close()
                root.destroy()
            except Exception:
                pass

    def test_source_switch_invalidates_underlying_snapshot_and_paths_stay_aligned(self):
        with tempfile.TemporaryDirectory() as tmp:
            root_dir = Path(tmp)
            paths = []
            for index in range(2):
                path = root_dir / f"aligned-{index}.txt"
                path.write_bytes(b"status=504 error=TimeoutError line=42\n")
                paths.append(path)
            clip = _Clipboard()
            controller = DesktopAppController(clip)
            controller.load_demo(run_verify=True)
            snapshot = controller.active_snapshot
            self.assertTrue(controller.session.is_snapshot_valid(snapshot))
            controller.select_source(1)
            self.assertFalse(controller.session.is_snapshot_valid(snapshot))
            self.assertFalse(controller.copy_verified_snapshot())
            controller.set_raw_view_visible(True)
            self.assertFalse(controller.state.can_copy)

            controller = DesktopAppController(clip, file_picker=_Picker(paths))
            controller.select_explicit_files(declared_kinds=[InputKind.TERMINAL_TEXT])
            controller.remove_source(0)
            self.assertEqual(len(controller.state.source_labels), len(controller.session.sources))
            self.assertEqual(len(controller.session.sources), 1)
            self.assertTrue(controller.run_prepare_sync().approved)
            self.assertEqual(controller.save_verified_snapshot(paths[1]).code, "output_is_input")
            self.assertEqual(controller.save_verified_snapshot(paths[0]).code, "output_exists")

    def test_tk_combobox_traceback_and_auto_jsonl_file_flow_match_core(self):
        try:
            import tkinter as tk
            from tkinter import ttk
        except Exception as exc:  # pragma: no cover
            self.skipTest(str(exc))
        try:
            root, controller = create_tk_desktop_app(clipboard=_Clipboard(), withdraw=True)
        except tk.TclError as exc:  # pragma: no cover
            self.skipTest(str(exc))
        try:
            combos = []
            texts = []
            buttons = []

            def walk(widget):
                for child in widget.winfo_children():
                    if isinstance(child, ttk.Combobox):
                        combos.append(child)
                    if isinstance(child, tk.Text):
                        texts.append(child)
                    if isinstance(child, ttk.Button):
                        buttons.append(child)
                    walk(child)

            walk(root)
            combos[0].set(InputKind.PYTHON_TRACEBACK.value)
            combos[0].event_generate("<<ComboboxSelected>>")
            texts[0].insert(
                "1.0",
                'Traceback (most recent call last):\n'
                '  File "/tmp/app.py", line 1, in <module>\n'
                '    run()\n'
                'ValueError: boom\n',
            )
            root.update()
            self.assertEqual(controller.state.source_kinds, (InputKind.PYTHON_TRACEBACK,))
            self.assertEqual(controller.run_prepare_sync().exit_code, 0)

            controller.clear()
            controller._file_picker = _Picker([
                BUNDLED_CASE504_DIR / "gateway.jsonl",
                BUNDLED_CASE504_DIR / "app.jsonl",
            ])
            combos[0].set(InputKind.UNKNOWN.value)
            combos[0].event_generate("<<ComboboxSelected>>")
            choose = next(button for button in buttons if button.cget("text") == "选择文件")
            choose.invoke()
            root.update()
            self.assertEqual(controller.state.source_kinds, (InputKind.REQUEST_JSONL, InputKind.REQUEST_JSONL))
            self.assertEqual(controller.run_prepare_sync().exit_code, 0)
        finally:
            try:
                controller.close()
                root.destroy()
            except Exception:
                pass


if __name__ == "__main__":
    unittest.main()
