"""Tests for V2-02-07: synthetic-data desktop prototype controller and optional Tk smoke."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import unittest

from traceveil.v2.contracts import EnvelopeFormat, SectionStatus
from traceveil.v2.demo_sample import load_frozen_demo_bytes
from traceveil.v2.desktop_proto import (
    DesktopPrototypeController,
    PrototypeViewState,
    create_tk_prototype,
)

PROJECT = Path(__file__).resolve().parents[1]


class _FakeClipboard:
    """Strict clipboard spy that records writes and forbids any read access."""

    def __init__(self) -> None:
        self.writes: list[str] = []
        self.read_attempts = 0

    def write_text(self, text: str) -> None:
        self.writes.append(text)

    def read_text(self) -> str:
        self.read_attempts += 1
        raise AssertionError("Prototype must never read system clipboard")


class _FakeFilePicker:
    def __init__(self, paths: list[Path] | None = None) -> None:
        self.calls = 0
        self._paths = paths or []

    def pick_files(self):
        self.calls += 1
        return list(self._paths)


class _SpyView:
    def __init__(self) -> None:
        self.states: list[PrototypeViewState] = []

    def render(self, state: PrototypeViewState) -> None:
        self.states.append(state)


class V20207DesktopPrototypeTests(unittest.TestCase):
    def test_v2_02_07_startup_does_not_read_clipboard_or_picker_and_copy_is_disabled(self):
        clipboard = _FakeClipboard()
        picker = _FakeFilePicker()
        view = _SpyView()

        ctrl = DesktopPrototypeController(clipboard, file_picker=picker, view=view)

        self.assertEqual(clipboard.read_attempts, 0)
        self.assertEqual(clipboard.writes, [])
        self.assertEqual(picker.calls, 0)
        self.assertEqual(len(view.states), 1)
        self.assertFalse(ctrl.state.can_copy)
        self.assertFalse(ctrl.state.demo_loaded)
        self.assertEqual(ctrl.state.privacy_status, SectionStatus.NA)
        self.assertEqual(ctrl.state.utility_status, SectionStatus.NA)
        self.assertEqual(ctrl.state.coverage_status, SectionStatus.NA)
        self.assertFalse(ctrl.copy_candidate())
        self.assertEqual(clipboard.writes, [])

    def test_v2_02_07_load_switch_copy_edit_disable_and_clear_paths(self):
        clipboard = _FakeClipboard()
        view = _SpyView()
        ctrl = DesktopPrototypeController(clipboard, view=view)

        # Load bundled demo (Markdown).
        loaded = ctrl.load_demo()
        self.assertTrue(loaded.demo_loaded)
        self.assertTrue(loaded.can_copy)
        self.assertEqual(loaded.privacy_status, SectionStatus.PASS)
        self.assertEqual(loaded.utility_status, SectionStatus.PASS)
        self.assertEqual(loaded.coverage_status, SectionStatus.PASS)
        self.assertEqual(len(loaded.source_texts), 2)
        self.assertEqual(loaded.active_source_index, 0)

        # Switch sources without losing unmodified demo approval.
        switched = ctrl.select_source(1)
        self.assertEqual(switched.active_source_index, 1)
        self.assertTrue(switched.can_copy)
        self.assertIn("TimeoutError", switched.source_texts[1])

        # Copy succeeds and writes exact frozen Markdown demo text.
        self.assertTrue(ctrl.copy_candidate())
        self.assertEqual(len(clipboard.writes), 1)
        self.assertEqual(
            clipboard.writes[0],
            load_frozen_demo_bytes(EnvelopeFormat.MARKDOWN).decode("utf-8"),
        )

        # Switching envelope format on unmodified demo updates to frozen JSONL and stays copyable.
        jsonl_state = ctrl.set_envelope_format(EnvelopeFormat.JSONL)
        self.assertTrue(jsonl_state.can_copy)
        self.assertTrue(ctrl.copy_candidate())
        self.assertEqual(len(clipboard.writes), 2)
        self.assertEqual(
            clipboard.writes[1],
            load_frozen_demo_bytes(EnvelopeFormat.JSONL).decode("utf-8"),
        )

        # Editing source immediately disables copy and revokes approval.
        edited = ctrl.edit_source(0, '{"request_id":"custom","status":504}\n')
        self.assertFalse(edited.can_copy)
        self.assertTrue(edited.modified_since_demo)
        self.assertEqual(edited.privacy_status, SectionStatus.REVIEW)
        self.assertFalse(ctrl.copy_candidate())
        self.assertEqual(len(clipboard.writes), 2)

        # Reload demo, edit question -> copy immediately disabled.
        ctrl.load_demo()
        self.assertTrue(ctrl.state.can_copy)
        ctrl.edit_question("Custom question with SYNTHETIC_MARKER")
        self.assertFalse(ctrl.state.can_copy)
        self.assertFalse(ctrl.copy_candidate())
        self.assertEqual(len(clipboard.writes), 2)

        # Reload demo, edit preview -> copy immediately disabled.
        ctrl.load_demo()
        self.assertTrue(ctrl.state.can_copy)
        ctrl.edit_preview("Tampered preview")
        self.assertFalse(ctrl.state.can_copy)
        self.assertFalse(ctrl.copy_candidate())
        self.assertEqual(len(clipboard.writes), 2)

        # Clear resets all inputs, preview, and statuses without touching clipboard.
        cleared = ctrl.clear()
        self.assertFalse(cleared.can_copy)
        self.assertFalse(cleared.demo_loaded)
        self.assertEqual(cleared.source_texts, ())
        self.assertEqual(cleared.preview_text, "")
        self.assertEqual(cleared.privacy_status, SectionStatus.NA)
        self.assertFalse(ctrl.copy_candidate())
        self.assertEqual(len(clipboard.writes), 2)
        self.assertEqual(clipboard.read_attempts, 0)

    def test_v2_02_07_cli_remains_usable_without_tkinter(self):
        env = dict(os.environ, PYTHONPATH=str(PROJECT / "src"), PYTHONDONTWRITEBYTECODE="1")
        script = (
            "import sys; sys.modules['tkinter'] = None; "
            "import traceveil.cli as cli, traceveil.v2.desktop_proto as dp; "
            "assert cli._parser() is not None; "
            "print('HEADLESS_OK')"
        )
        res = subprocess.run(
            [sys.executable, "-c", script],
            cwd=PROJECT,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("HEADLESS_OK", res.stdout)

    def test_v2_02_07_tk_window_smoke_without_touching_system_clipboard(self):
        clipboard = _FakeClipboard()
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest("tkinter unavailable in this Python environment")
        try:
            root, ctrl = create_tk_prototype(clipboard=clipboard, withdraw=True)
        except tk.TclError as exc:
            self.skipTest(f"display unavailable for Tk smoke test: {exc}")
        try:
            self.assertFalse(ctrl.state.can_copy)
            ctrl.load_demo()
            self.assertTrue(ctrl.state.can_copy)
            self.assertTrue(ctrl.copy_candidate())
            self.assertEqual(len(clipboard.writes), 1)
            ctrl.edit_source(0, "modified")
            self.assertFalse(ctrl.state.can_copy)
            ctrl.clear()
            self.assertEqual(ctrl.state.source_texts, ())
            root.update_idletasks()
        finally:
            root.destroy()
        self.assertEqual(clipboard.read_attempts, 0)


if __name__ == "__main__":
    unittest.main()
