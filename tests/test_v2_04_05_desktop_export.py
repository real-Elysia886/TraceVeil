"""Tests for V2-04-05: desktop copy and exclusive save snapshot consistency."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from traceveil.v2 import render as render_mod
from traceveil.v2.contracts import EnvelopeFormat, InputKind
from traceveil.v2.demo_sample import BUNDLED_CASE504_DIR
from traceveil.v2.desktop_app import (
    CLIPBOARD_HISTORY_WARNING,
    DesktopAppController,
)

PROJECT = Path(__file__).resolve().parents[1]


class _ToggleFailClipboard:
    def __init__(self) -> None:
        self.fail_next = False
        self.writes: list[str] = []
        self.attempts = 0

    def write_text(self, text: str) -> None:
        self.attempts += 1
        if self.fail_next:
            self.fail_next = False
            raise PermissionError("CLIPBOARD_PRIVATE_ACCESS_DENIED_999")
        self.writes.append(text)


class _StaticPicker:
    def __init__(self, paths: list[Path]) -> None:
        self.paths = paths

    def pick_files(self) -> list[Path]:
        return list(self.paths)


class V20405DesktopExportTests(unittest.TestCase):
    def test_interrupt_during_save_cleans_only_the_partial_and_propagates(self):
        ctrl = DesktopAppController(_ToggleFailClipboard())
        ctrl.load_demo()

        def interrupt(path, mode):
            stream = mock.Mock(wraps=path.open(mode))
            stream.write.side_effect = KeyboardInterrupt
            return stream

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "interrupted.md"
            with self.assertRaises(KeyboardInterrupt):
                ctrl.save_verified_snapshot(path, opener=interrupt)
            self.assertFalse(path.exists())

    def test_v2_04_05_controller_matches_cli_prepare_and_preview_clipboard_file_bytes_are_identical_without_rerender(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            env = dict(
                os.environ,
                PYTHONPATH=str(PROJECT / "src"),
                PYTHONDONTWRITEBYTECODE="1",
                PYTHONIOENCODING="utf-8",
            )
            cli_out = tmp_dir / "cli-prepared.md"
            cli_proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "traceveil",
                    "prepare",
                    "--source",
                    str(BUNDLED_CASE504_DIR / "gateway.jsonl"),
                    "--source",
                    str(BUNDLED_CASE504_DIR / "app.jsonl"),
                    "--kind",
                    "request-jsonl",
                    "--format",
                    "markdown",
                    "--out",
                    str(cli_out),
                ],
                cwd=tmp_dir,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(cli_proc.returncode, 0, cli_proc.stderr)

            clip = _ToggleFailClipboard()
            ctrl = DesktopAppController(clip)
            ctrl.load_demo(run_verify=True)
            self.assertEqual(ctrl.state.exit_code, cli_proc.returncode)
            self.assertTrue(ctrl.state.can_copy)
            self.assertTrue(ctrl.state.can_save)
            self.assertEqual(ctrl.state.clipboard_history_notice, CLIPBOARD_HISTORY_WARNING)

            snap = ctrl.active_snapshot
            assert snap is not None
            expected_bytes = snap.payload_bytes
            expected_text = ctrl.state.preview_text
            self.assertEqual(expected_text.encode("utf-8"), expected_bytes)

            # Unconfirmed copy/save must produce ZERO side effects!
            unconf_copy = ctrl.copy_verified_snapshot_detailed(confirmed=False)
            self.assertFalse(unconf_copy.ok)
            self.assertEqual(unconf_copy.code, "confirmation_required")
            self.assertEqual(clip.attempts, 0)

            unconf_dest = tmp_dir / "should-not-exist.md"
            unconf_save = ctrl.save_verified_snapshot(unconf_dest, confirmed=False)
            self.assertFalse(unconf_save.ok)
            self.assertEqual(unconf_save.code, "confirmation_required")
            self.assertFalse(unconf_dest.exists())

            # Confirmed copy & save MUST NOT re-render; both consume the exact same VerifiedSnapshot!
            desk_out = tmp_dir / "desktop-saved.md"
            with (
                mock.patch.object(render_mod, "render_projection", side_effect=AssertionError("must not rerender")),
                mock.patch.object(render_mod, "render_candidate", side_effect=AssertionError("must not rerender")),
            ):
                copy_res = ctrl.copy_verified_snapshot_detailed(confirmed=True)
                save_res = ctrl.save_verified_snapshot(desk_out, confirmed=True)

            self.assertTrue(copy_res.ok)
            self.assertIn(CLIPBOARD_HISTORY_WARNING, copy_res.message)
            self.assertTrue(save_res.ok)
            self.assertEqual(len(clip.writes), 1)
            self.assertEqual(clip.writes[0], expected_text)
            self.assertEqual(desk_out.read_bytes(), expected_bytes)
            self.assertEqual(desk_out.read_bytes().decode("utf-8"), clip.writes[0])

    def test_v2_04_05_access_denied_write_failure_retry_post_edit_invalidation_and_clear_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            gw_copy = tmp_dir / "gw.jsonl"
            app_copy = tmp_dir / "app.jsonl"
            gw_copy.write_bytes((BUNDLED_CASE504_DIR / "gateway.jsonl").read_bytes())
            app_copy.write_bytes((BUNDLED_CASE504_DIR / "app.jsonl").read_bytes())

            clip = _ToggleFailClipboard()
            ctrl = DesktopAppController(clip, file_picker=_StaticPicker([gw_copy, app_copy]))
            ctrl.select_explicit_files(
                declared_kinds=[InputKind.REQUEST_JSONL, InputKind.REQUEST_JSONL],
                run_verify=True,
            )
            ctrl.set_envelope_format(EnvelopeFormat.JSONL)
            ctrl.run_prepare_sync()
            self.assertEqual(ctrl.state.exit_code, 0)
            snap = ctrl.active_snapshot
            assert snap is not None

            # 1. Simulated clipboard PermissionError -> safe fixed code, no raw error echo, retry succeeds!
            clip.fail_next = True
            fail_copy = ctrl.copy_verified_snapshot_detailed(confirmed=True)
            self.assertFalse(fail_copy.ok)
            self.assertEqual(fail_copy.code, "clipboard_write_error")
            self.assertTrue(fail_copy.can_retry)
            self.assertNotIn("CLIPBOARD_PRIVATE_ACCESS_DENIED_999", fail_copy.message)
            self.assertEqual(len(clip.writes), 0)

            retry_copy = ctrl.retry_last_export()
            self.assertTrue(retry_copy.ok)
            self.assertEqual(len(clip.writes), 1)
            self.assertEqual(clip.writes[0].encode("utf-8"), snap.payload_bytes)

            # 2. Saving over an input file or existing file is refused without overwriting bytes!
            refuse_in = ctrl.save_verified_snapshot(gw_copy, confirmed=True)
            self.assertFalse(refuse_in.ok)
            self.assertEqual(refuse_in.code, "output_is_input")
            self.assertEqual(gw_copy.read_bytes(), (BUNDLED_CASE504_DIR / "gateway.jsonl").read_bytes())

            existing = tmp_dir / "existing.jsonl"
            existing.write_bytes(b"KEEP_ME_UNTOUCHED")
            refuse_ex = ctrl.save_verified_snapshot(existing, confirmed=True)
            self.assertFalse(refuse_ex.ok)
            self.assertEqual(refuse_ex.code, "output_exists")
            self.assertTrue(refuse_ex.can_retry)
            self.assertEqual(existing.read_bytes(), b"KEEP_ME_UNTOUCHED")

            # 3. Simulated partial write failure cleans partial file and retry to fresh path succeeds!
            partial_target = tmp_dir / "partial-fail.jsonl"
            real_open = Path.open

            class _PartialFailStream:
                def __init__(self, inner):
                    self._inner = inner
                    self.fileno = inner.fileno
                def write(self, data):
                    self._inner.write(data[:4])
                    raise OSError("PRIVATE_DISK_FULL_777")
                def flush(self):
                    self._inner.flush()
                def close(self):
                    self._inner.close()

            fail_save = ctrl.save_verified_snapshot(
                partial_target,
                confirmed=True,
                opener=lambda p, m: _PartialFailStream(real_open(p, m)),
            )
            self.assertFalse(fail_save.ok)
            self.assertEqual(fail_save.code, "output_write_error")
            self.assertTrue(fail_save.can_retry)
            self.assertNotIn("PRIVATE_DISK_FULL_777", fail_save.message)
            self.assertFalse(partial_target.exists())

            retry_save = ctrl.retry_last_export(dest_path=partial_target)
            self.assertTrue(retry_save.ok)
            self.assertEqual(partial_target.read_bytes(), snap.payload_bytes)

            # 4. Edit after verification immediately blocks copy, save, and retry (zero side effects)!
            ctrl.edit_question("Edited after verify")
            self.assertFalse(ctrl.state.can_copy)
            self.assertFalse(ctrl.state.can_save)
            writes_before = len(clip.writes)
            blocked_copy = ctrl.copy_verified_snapshot_detailed(confirmed=True)
            blocked_path = tmp_dir / "blocked.jsonl"
            blocked_save = ctrl.save_verified_snapshot(blocked_path, confirmed=True)
            self.assertFalse(blocked_copy.ok)
            self.assertEqual(blocked_copy.code, "snapshot_unavailable")
            self.assertFalse(blocked_save.ok)
            self.assertEqual(blocked_save.code, "snapshot_unavailable")
            self.assertEqual(len(clip.writes), writes_before)
            self.assertFalse(blocked_path.exists())

            # 5. Clear leaves zero usable snapshot, zero retry state, and zero preview!
            ctrl.clear()
            self.assertIsNone(ctrl.active_snapshot)
            self.assertEqual(ctrl.state.preview_text, "")
            self.assertIsNone(ctrl.state.last_export_result)
            after_clear_retry = ctrl.retry_last_export()
            self.assertFalse(after_clear_retry.ok)
            self.assertEqual(after_clear_retry.code, "no_retry_pending")


if __name__ == "__main__":
    unittest.main()
