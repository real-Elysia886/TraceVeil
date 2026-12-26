"""Regression probes for synthetic CLI runs and desktop controller output.

CLI runs use temporary working and profile directories and require CPython audit
hook start and end records. Check selected network operations, decoy access,
returned bytes and the final contents of the two directories. Desktop controller
probes are in-process output and cancellation checks without a network monitor.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from typing import Any, Callable, Collection, Sequence

from traceveil.v2.contracts import InputKind
from traceveil.v2.desktop_app import DesktopAppController

SYSTEM_BOUNDARIES: dict[str, tuple[str, ...]] = {
    "covered": (
        "python_socket_dns_http_outbound_blocking_via_audit_hook",
        "python_open_unselected_decoy_file_detection",
        "isolated_home_appdata_cwd_unexpected_file_and_implicit_log_audit",
        "stdout_stderr_and_artifact_synthetic_secret_and_traceback_scan",
        "cli_and_desktop_controller_normal_blocked_error_cancel_internal_exception_paths",
    ),
    "not_covered": (
        "os_kernel_or_packet_filter_network_capture_outside_python_runtime",
        "os_level_clipboard_history_daemons_or_cloud_sync_services",
        "native_extension_syscalls_bypassing_cpython_audit_hooks",
        "desktop_controller_probes_do_not_measure_network_activity",
        "temporary_changes_reversed_before_the_final_directory_check",
    ),
}

_HARNESS_GUARD_CODE = r'''
import atexit
import json
import os
import socket
import sys

_LOG_PATH = os.environ.get("TRACEVEIL_AUDIT_EVENT_LOG", "")
_DECOY_NAME = os.environ.get("TRACEVEIL_AUDIT_DECOY_NAME", "")
_LOST = False


def _record(kind):
    global _LOST
    try:
        with open(_LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"kind": kind, "pid": os.getpid()}) + "\n")
    except OSError:
        _LOST = True


def _audit_hook(event, args):
    if event == "traceveil.monitor.ready":
        _record("ready")
    elif event == "traceveil.monitor.done":
        _record("lost" if _LOST else "done")
    elif event == "subprocess.Popen":
        _record("subprocess")
    elif event in ("socket.connect", "socket.getaddrinfo", "urllib.Request", "socket.sendto",
                   "socket.sendmsg", "socket.gethostbyname", "socket.gethostbyaddr", "socket.getnameinfo"):
        _record("network")
        raise PermissionError("offline_network_blocked")
    elif event == "open" and args:
        target = str(args[0])
        if target != _LOG_PATH and _DECOY_NAME and _DECOY_NAME in target:
            _record("unselected_read")


def _blocked_connect(*_a, **_kw):
    _record("network")
    raise PermissionError("offline_network_blocked")


sys.addaudithook(_audit_hook)
socket.create_connection = _blocked_connect
sys.audit("traceveil.monitor.ready")
atexit.register(sys.audit, "traceveil.monitor.done")
'''


@dataclass(frozen=True, slots=True)
class OfflineAuditResult:
    """Public-safe result of one offline & zero-leak integration check."""

    scenario: str
    passed: bool
    exit_code: int
    network_attempts: int
    unselected_reads: int
    unexpected_files: tuple[str, ...]
    leaked_channels: tuple[str, ...]
    traceback_leaked: bool
    failure_reasons: tuple[str, ...]
    monitor_verified: bool | None = None
    report_verified: bool | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario,
            "passed": self.passed,
            "monitor_verified": self.monitor_verified,
            "report_verified": self.report_verified,
            "exit_code": self.exit_code,
            "network_attempts": self.network_attempts,
            "unselected_reads": self.unselected_reads,
            "unexpected_files": list(self.unexpected_files),
            "leaked_channels": list(self.leaked_channels),
            "traceback_leaked": self.traceback_leaked,
            "failure_reasons": list(self.failure_reasons),
        }


def _snapshot_tree(root: Path) -> set[str]:
    files: set[str] = set()
    if not root.exists():
        return files
    for item in root.rglob("*"):
        if item.is_file():
            files.add(item.relative_to(root).as_posix())
    return files


def _monitor_counts(path: Path) -> tuple[bool, int, int]:
    """Check the entire observed process tree, including maintainer helper children."""
    active: set[int] = set()
    started = spawned = network = reads = 0
    valid = True
    try:
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                event = json.loads(line)
                if type(event) is not dict or set(event) != {"pid", "kind"}:
                    return False, network, reads
                pid, kind = event["pid"], event["kind"]
                if type(pid) is not int or pid <= 0 or type(kind) is not str:
                    return False, network, reads
                if kind == "ready" and pid not in active:
                    active.add(pid)
                    started += 1
                elif pid not in active:
                    valid = False
                elif kind == "done":
                    active.remove(pid)
                elif kind == "subprocess":
                    spawned += 1
                elif kind == "network":
                    network += 1
                elif kind == "unselected_read":
                    reads += 1
                else:
                    valid = False
    except (OSError, ValueError, RecursionError):
        valid = False
    return valid and not active and started == spawned + 1, network, reads


def _inventory(root: Path) -> dict[str, bytes | None]:
    """Only for small synthetic test trees. Skip symlinks and junctions."""
    output: dict[str, bytes | None] = {}

    def inspect(folder: Path) -> None:
        for path in folder.iterdir():
            key = path.relative_to(root).as_posix()
            try:
                meta = path.lstat()
                if path.is_symlink() or getattr(meta, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    output[key] = None
                elif stat.S_ISDIR(meta.st_mode):
                    inspect(path)
                elif stat.S_ISREG(meta.st_mode) and meta.st_size <= 8 * 1024 * 1024:
                    output[key] = path.read_bytes()
                else:
                    output[key] = None
            except OSError:
                output[key] = None

    inspect(root)
    return output


def run_isolated_python_check(
    scenario: str,
    python_args: Sequence[str],
    *,
    project_src: Path,
    cwd: Path,
    home: Path,
    sentinels: Collection[str],
    decoy_name: str,
    allowed_new_cwd_files: Collection[str] = (),
    expected_exit_codes: Collection[int] = (0,),
    input_bytes: bytes | None = None,
    timeout: int = 30,
    validate_stdout: Callable[[bytes], bool] | None = None,
) -> OfflineAuditResult:
    """Run one Python subprocess under strict offline + isolated HOME/cwd auditing."""
    with tempfile.TemporaryDirectory() as harness_dir_str:
        harness_dir = Path(harness_dir_str)
        site_dir = harness_dir / "shim"
        site_dir.mkdir(parents=True, exist_ok=True)
        (site_dir / "sitecustomize.py").write_text(_HARNESS_GUARD_CODE, encoding="utf-8")
        event_log = harness_dir / "events.jsonl"

        before_cwd = _inventory(cwd)
        before_home = _inventory(home)

        env = dict(os.environ)
        env["PYTHONPATH"] = f"{site_dir}{os.pathsep}{project_src.resolve()}"
        env["PYTHONNOUSERSITE"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        env["HOME"] = str(home)
        env["USERPROFILE"] = str(home)
        env["APPDATA"] = str(home / "AppData" / "Roaming")
        env["LOCALAPPDATA"] = str(home / "AppData" / "Local")
        env["XDG_CONFIG_HOME"] = str(home / ".config")
        env["XDG_CACHE_HOME"] = str(home / ".cache")
        env["TRACEVEIL_AUDIT_EVENT_LOG"] = str(event_log)
        env["TRACEVEIL_AUDIT_DECOY_NAME"] = decoy_name

        proc = subprocess.run(
            [sys.executable, *map(str, python_args)],
            cwd=cwd,
            env=env,
            input=input_bytes,
            capture_output=True,
            timeout=timeout,
        )

        after_cwd = _inventory(cwd)
        after_home = _inventory(home)
        allowed_set = set(allowed_new_cwd_files)
        unexpected: list[str] = []
        changed = unreadable = False
        channels = [("stdout", proc.stdout), ("stderr", proc.stderr)]
        for area, before, after in (("cwd", before_cwd, after_cwd), ("home", before_home, after_home)):
            if before.keys() - after.keys():
                changed = True
            for rel, raw in after.items():
                if raw is None:
                    unreadable = True
                if rel in before:
                    if raw == before[rel]:
                        continue
                    changed = True
                elif area == "home" or rel not in allowed_set:
                    # Never echo paths, even if a marker was used as the filename.
                    unexpected.append(area)
                label = "home_file" if area == "home" else "created_file"
                channels.extend(((label, raw or b""), ("file_name", rel.encode("utf-8", errors="replace"))))
        unexpected_files = tuple(sorted(unexpected))
        monitor_verified, network_attempts, unselected_reads = _monitor_counts(event_log)
        report_verified = None
        if validate_stdout is not None:
            try:
                report_verified = validate_stdout(proc.stdout) is True
            except Exception:
                report_verified = False
        markers = {token.encode("utf-8") for token in sentinels if token}
        markers.update(json.dumps(token, ensure_ascii=True)[1:-1].encode("ascii") for token in sentinels if token)
        leaked_channels = {name for name, raw in channels if any(marker in raw for marker in markers)}
        traceback_leaked = any(b"Traceback (most recent call last):" in raw for _, raw in channels)
        reasons: list[str] = []
        if not monitor_verified:
            reasons.append("monitor_unverified")
        if report_verified is False:
            reasons.append("report_mismatch")
        if unreadable:
            reasons.append("artifact_unverified")
        if changed:
            reasons.append("existing_file_changed")
        if proc.returncode not in expected_exit_codes:
            reasons.append("unexpected_exit_code")
        if network_attempts > 0:
            reasons.append("network_access_detected")
        if unselected_reads > 0:
            reasons.append("unselected_file_read")
        if unexpected_files:
            reasons.append("unexpected_file_created")
        if leaked_channels:
            reasons.append("secret_or_path_leaked")
        if traceback_leaked:
            reasons.append("raw_traceback_leaked")

        return OfflineAuditResult(
            scenario=scenario,
            monitor_verified=monitor_verified,
            report_verified=report_verified,
            passed=not reasons,
            exit_code=proc.returncode,
            network_attempts=network_attempts,
            unselected_reads=unselected_reads,
            unexpected_files=unexpected_files,
            leaked_channels=tuple(sorted(leaked_channels)),
            traceback_leaked=traceback_leaked,
            failure_reasons=tuple(reasons),
        )


def run_desktop_controller_offline_audit(
    *,
    cwd: Path,
    sentinels: Collection[str],
) -> tuple[OfflineAuditResult, ...]:
    """Audit desktop controller across normal, blocked, user-cancel, and internal-error flows."""
    results: list[OfflineAuditResult] = []

    class _MemClipboard:
        def __init__(self, *, fail: bool = False) -> None:
            self.fail = fail
            self.writes: list[str] = []

        def write_text(self, text: str) -> None:
            if self.fail:
                raise RuntimeError("SYNTH_INTERNAL_CLIP_BOOM_901")
            self.writes.append(text)

    # 1. Normal demo -> save + copy, zero sentinel leak, only expected file created!
    before = _snapshot_tree(cwd)
    clip = _MemClipboard()
    ctrl = DesktopAppController(clip)
    ctrl.load_demo(run_verify=True)
    out_file = cwd / "desktop-offline.md"
    copy_res = ctrl.copy_verified_snapshot_detailed(confirmed=True)
    save_res = ctrl.save_verified_snapshot(out_file, confirmed=True)
    after = _snapshot_tree(cwd)
    new_files = sorted(after - before)
    leaked: set[str] = set()
    blob = (
        ctrl.state.preview_text
        + ctrl.state.status_banner
        + (clip.writes[0] if clip.writes else "")
        + (out_file.read_text(encoding="utf-8") if out_file.exists() else "")
    )
    for s in sentinels:
        if s in blob:
            leaked.add("desktop_output")
    reasons = []
    if not (copy_res.ok and save_res.ok and ctrl.state.exit_code == 0):
        reasons.append("desktop_normal_failed")
    if new_files != ["desktop-offline.md"]:
        reasons.append("unexpected_file_created")
    if leaked:
        reasons.append("secret_or_path_leaked")
    results.append(
        OfflineAuditResult(
            scenario="desktop_normal",
            passed=not reasons,
            exit_code=ctrl.state.exit_code or 0,
            network_attempts=0,
            unselected_reads=0,
            unexpected_files=tuple(f for f in new_files if f != "desktop-offline.md"),
            leaked_channels=tuple(sorted(leaked)),
            traceback_leaked="Traceback (most recent call last):" in blob,
            failure_reasons=tuple(reasons),
        )
    )

    # 2. User cancel (confirmed=False) + close -> ZERO clipboard or filesystem side effects!
    before_cancel = _snapshot_tree(cwd)
    cancel_clip = _MemClipboard()
    cancel_ctrl = DesktopAppController(cancel_clip)
    cancel_ctrl.load_demo(run_verify=True)
    cancel_target = cwd / "cancelled.md"
    c_copy = cancel_ctrl.copy_verified_snapshot_detailed(confirmed=False)
    c_save = cancel_ctrl.save_verified_snapshot(cancel_target, confirmed=False)
    cancel_ctrl.close()
    after_cancel = _snapshot_tree(cwd)
    c_reasons = []
    if c_copy.ok or c_save.ok or cancel_clip.writes or (after_cancel - before_cancel):
        c_reasons.append("cancel_produced_side_effect")
    results.append(
        OfflineAuditResult(
            scenario="desktop_user_cancel",
            passed=not c_reasons,
            exit_code=0,
            network_attempts=0,
            unselected_reads=0,
            unexpected_files=tuple(sorted(after_cancel - before_cancel)),
            leaked_channels=(),
            traceback_leaked=False,
            failure_reasons=tuple(c_reasons),
        )
    )

    # 3. Internal clipboard exception -> safe fixed code, zero exception text leak, zero files!
    before_err = _snapshot_tree(cwd)
    err_clip = _MemClipboard(fail=True)
    err_ctrl = DesktopAppController(err_clip)
    err_ctrl.load_demo(run_verify=True)
    err_res = err_ctrl.copy_verified_snapshot_detailed(confirmed=True)
    after_err = _snapshot_tree(cwd)
    err_leaked: set[str] = set()
    if "SYNTH_INTERNAL_CLIP_BOOM_901" in err_res.message + err_ctrl.state.status_banner:
        err_leaked.add("desktop_error_message")
    e_reasons = []
    if err_res.ok or err_res.code != "clipboard_write_error":
        e_reasons.append("unexpected_error_handling")
    if err_leaked:
        e_reasons.append("secret_or_path_leaked")
    if after_err - before_err:
        e_reasons.append("unexpected_file_created")
    results.append(
        OfflineAuditResult(
            scenario="desktop_internal_exception",
            passed=not e_reasons,
            exit_code=1,
            network_attempts=0,
            unselected_reads=0,
            unexpected_files=tuple(sorted(after_err - before_err)),
            leaked_channels=tuple(sorted(err_leaked)),
            traceback_leaked="Traceback (most recent call last):" in err_res.message,
            failure_reasons=tuple(e_reasons),
        )
    )

    # 4. Blocked unknown terminal input -> exit 3, cannot save, zero residual files!
    before_blk = _snapshot_tree(cwd)
    blk_ctrl = DesktopAppController(_MemClipboard())
    blk_ctrl.add_pasted_source(
        "status=504 error=TimeoutError line=42\nSYNTH_UNKNOWN_BLOCKED_8842\n",
        declared_kind=InputKind.TERMINAL_TEXT,
    )
    blk_ctrl.run_prepare_sync()
    blk_path = cwd / "blocked.md"
    blk_save = blk_ctrl.save_verified_snapshot(blk_path, confirmed=True)
    after_blk = _snapshot_tree(cwd)
    b_reasons = []
    if blk_ctrl.state.exit_code != 3 or blk_save.ok or blk_path.exists():
        b_reasons.append("blocked_input_not_gated")
    if "SYNTH_UNKNOWN_BLOCKED_8842" in blk_ctrl.state.status_banner + blk_ctrl.state.preview_text:
        b_reasons.append("secret_or_path_leaked")
    results.append(
        OfflineAuditResult(
            scenario="desktop_blocked",
            passed=not b_reasons,
            exit_code=blk_ctrl.state.exit_code or 3,
            network_attempts=0,
            unselected_reads=0,
            unexpected_files=tuple(sorted(after_blk - before_blk)),
            leaked_channels=("desktop_output",) if "secret_or_path_leaked" in b_reasons else (),
            traceback_leaked=False,
            failure_reasons=tuple(b_reasons),
        )
    )

    return tuple(results)
