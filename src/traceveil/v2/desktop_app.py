"""Desktop application controller and thin Tk view wired to real V2-03-10 service (V2-04-04).

Design invariants:
- Zero clipboard reads, zero auto file-picker prompts, and zero history loading on startup.
- Both bundled synthetic 504 demo sources and user-pasted/explicitly-picked files
  pass through the exact same ``PrepareSession`` / ``prepare_candidate`` pipeline.
- Any edit to sources, question, format, or policy immediately increments revision,
  drops ``active_snapshot``, and disables copy/export actions.
- High-risk items can NEVER be ignored or marked KEEP (enforces V2-03-01).
- Long-running prepare jobs run in a worker thread and dispatch completions back
  to the main thread strictly gated by ``(input_revision, policy_revision)`` and
  window liveness (closed windows drop late completions silently).
- ``tkinter`` is imported lazily so CLI and headless environments remain unaffected.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
import threading
from typing import Collection, Mapping, Protocol, Sequence

from .adapter_jsonl import DEFAULT_REQUEST_CONFIG, RequestJSONLConfig
from .contracts import (
    AuditReport,
    ContractError,
    EnvelopeFormat,
    ExitCode,
    FindingCategory,
    InputKind,
    IssueRef,
    Location,
    PolicyAction,
    SectionStatus,
    Source,
    TextSpan,
)
from .demo_sample import BUNDLED_CASE504_DIR, DEMO_QUESTION
from .desktop_proto import ClipboardAdapter, FilePickerAdapter
from .ingest import file_input, paste_input, read_sources
from .policy import HIGH_RISK_CATEGORIES, ManualAnnotation
from .safe_io import ensure_output_not_input, write_exclusive_bytes
from .service import PrepareOutcome, PrepareSession, PrepareToken, VerifiedSnapshot

CLIPBOARD_HISTORY_WARNING = (
    "提示：复制到系统剪贴板可能被操作系统剪贴板历史或同步服务留存；"
    "如需减少留痕，请优先使用“另存已验文件”。"
)


@dataclass(frozen=True, slots=True)
class ExportResult:
    """Public-safe result of copying or exclusively saving a VerifiedSnapshot."""

    ok: bool
    action: str  # "copy" | "save"
    code: str
    message: str
    can_retry: bool
    byte_length: int = 0


class MainThreadDispatcher(Protocol):
    """Schedules worker-thread completion callbacks onto the UI main thread."""

    def dispatch(self, callback: Callable[[], None]) -> None: ...


class InlineDispatcher:
    """Immediate dispatcher for synchronous/headless tests."""

    def dispatch(self, callback: Callable[[], None]) -> None:
        callback()


class DesktopViewAdapter(Protocol):
    """Thin UI view callback receiving immutable state snapshots."""

    def render(self, state: DesktopViewState) -> None: ...


@dataclass(frozen=True, slots=True)
class ActionableIssue:
    """Public-safe coordinate & guidance item for desktop manual review."""

    code: str
    section: str
    severity: str
    source: int | None
    record: int | None
    line: int | None
    span_start: int | None
    span_end: int | None
    category: str | None
    guidance: str
    can_manual_remove: bool
    high_risk_blocked: bool


@dataclass(frozen=True, slots=True)
class SourceEntry:
    """One explicit input source held in the desktop controller."""

    label: str
    declared_kind: InputKind
    raw_text: str
    source_obj: Source


@dataclass(frozen=True, slots=True)
class DesktopViewState:
    """Immutable view snapshot rendered by the thin Tk window (or test spy)."""

    input_revision: int
    policy_revision: int
    busy: bool
    closed: bool
    envelope_format: EnvelopeFormat
    active_source_index: int
    source_labels: tuple[str, ...]
    source_kinds: tuple[InputKind, ...]
    raw_view_visible: bool
    active_raw_text: str
    question_text: str
    preview_text: str
    exit_code: int | None
    privacy_status: SectionStatus
    utility_status: SectionStatus
    coverage_status: SectionStatus
    privacy_summary: str
    utility_summary: str
    coverage_summary: str
    actionable_issues: tuple[ActionableIssue, ...]
    can_copy: bool
    can_save: bool
    status_banner: str
    clipboard_history_notice: str = CLIPBOARD_HISTORY_WARNING
    last_export_result: ExportResult | None = None


def _guess_kind_for_path(path: Path, text: str) -> InputKind:
    suffix = path.suffix.lower()
    if suffix in (".jsonl", ".ndjson"):
        return InputKind.REQUEST_JSONL
    if "Traceback (most recent call last):" in text:
        return InputKind.PYTHON_TRACEBACK
    return InputKind.TERMINAL_TEXT


def _build_actionable_issue(issue: IssueRef) -> ActionableIssue:
    high_risk = issue.category in HIGH_RISK_CATEGORIES if issue.category is not None else False
    can_remove = (
        not high_risk
        and issue.code in {"uncovered_segment", "uncovered_free_text", "question_uncovered_segment"}
        and issue.span is not None
    )
    pos_parts: list[str] = []
    if issue.source is not None:
        pos_parts.append(f"来源 {issue.source}")
    if issue.line is not None:
        pos_parts.append(f"第 {issue.line} 行")
    elif issue.record is not None:
        pos_parts.append(f"第 {issue.record} 条")
    if issue.span is not None:
        pos_parts.append(f"[{issue.span.start}..{issue.span.end}]")
    loc_prefix = " ".join(pos_parts)

    if high_risk:
        guidance = f"{loc_prefix} 命中高风险敏感项（{issue.code}）：必须完整移除，禁止一键忽略。".strip()
    elif can_remove:
        guidance = f"{loc_prefix} 含未支持/未覆盖文本（{issue.code}）：可手动删除该段后重新核验。".strip()
    elif issue.code in {"no_valid_original_query_results", "empty_request_id"}:
        guidance = f"{loc_prefix} 缺少有效请求关联键（{issue.code}）：请确认字段归属或补充含请求号的日志。".strip()
    elif issue.section == "utility":
        guidance = f"{loc_prefix} 线索关联或诊断字段核验未通过（{issue.code}）：请检查来源对应关系。".strip()
    else:
        guidance = f"{loc_prefix} 需复核项（{issue.code}）：请核对输入格式与覆盖范围后重新核验。".strip()

    return ActionableIssue(
        code=issue.code,
        section=issue.section,
        severity=issue.severity,
        source=issue.source,
        record=issue.record,
        line=issue.line,
        span_start=issue.span.start if issue.span is not None else None,
        span_end=issue.span.end if issue.span is not None else None,
        category=str(issue.category) if issue.category is not None else None,
        guidance=guidance,
        can_manual_remove=can_remove,
        high_risk_blocked=high_risk,
    )


class DesktopAppController:
    """Headless testable desktop controller backed by V2-03-10 PrepareSession."""

    def __init__(
        self,
        clipboard: ClipboardAdapter,
        *,
        file_picker: FilePickerAdapter | None = None,
        view: DesktopViewAdapter | None = None,
        dispatcher: MainThreadDispatcher | None = None,
    ) -> None:
        self._clipboard = clipboard
        self._file_picker = file_picker
        self._view = view
        self._dispatcher: MainThreadDispatcher = dispatcher or InlineDispatcher()
        self._session = PrepareSession()
        self._entries: list[SourceEntry] = []
        self._source_file_paths: list[Path] = []
        self._active_source_index: int = 0
        self._raw_view_visible: bool = False
        self._busy: bool = False
        self._closed: bool = False
        self._envelope_format: EnvelopeFormat = EnvelopeFormat.MARKDOWN
        self._last_export_result: ExportResult | None = None
        self._last_failed_action: str | None = None
        self._last_failed_dest: Path | None = None
        self._state = self._build_state(
            banner="就绪 · 请显式选择文件、粘贴文本或加载合成 504 示例（启动时不读取剪贴板或历史）"
        )
        self._emit()

    @property
    def state(self) -> DesktopViewState:
        return self._state

    @property
    def session(self) -> PrepareSession:
        return self._session

    @property
    def active_snapshot(self) -> VerifiedSnapshot | None:
        return self._session.active_snapshot

    @property
    def last_report(self) -> AuditReport | None:
        return self._session.last_report

    def _emit(self) -> None:
        if not self._closed and self._view is not None:
            self._view.render(self._state)

    def _rebuild_sources(self, *, synthetic_demo: bool = False) -> None:
        requests = [
            paste_input(entry.raw_text, declared_kind=entry.declared_kind)
            for entry in self._entries
        ]
        if requests:
            built = read_sources(requests, question=self._session.question)
            self._entries = [
                SourceEntry(
                    label=entry.label,
                    declared_kind=entry.declared_kind,
                    raw_text=entry.raw_text,
                    source_obj=src,
                )
                for entry, src in zip(self._entries, built)
            ]
            self._session.set_sources(built, synthetic_demo=synthetic_demo)
        else:
            self._session.set_sources((), synthetic_demo=False)

    def _build_state(
        self,
        *,
        banner: str,
        report: AuditReport | None = None,
        snapshot: VerifiedSnapshot | None = None,
    ) -> DesktopViewState:
        labels = tuple(e.label for e in self._entries)
        kinds = tuple(e.declared_kind for e in self._entries)
        active_idx = min(self._active_source_index, len(self._entries) - 1) if self._entries else 0
        raw_text = (
            self._entries[active_idx].raw_text
            if (self._raw_view_visible and self._entries)
            else ("[原值默认隐藏：点击“按需查看原文”后仅本地展示]" if self._entries else "")
        )

        if report is None:
            privacy_status = SectionStatus.NA
            utility_status = SectionStatus.NA
            coverage_status = SectionStatus.NA
            privacy_summary = "待核验"
            utility_summary = "待核验"
            coverage_summary = f"已加载 {len(self._entries)} 份来源（尚未核验）" if self._entries else "未选择来源"
            issues: tuple[ActionableIssue, ...] = ()
            exit_code: int | None = None
        else:
            privacy_status = report.privacy.status
            utility_status = report.utility.status
            coverage_status = report.coverage.status
            privacy_summary = f"{privacy_status} ({', '.join(report.privacy.reason_codes)})"
            utility_summary = f"{utility_status} ({', '.join(report.utility.reason_codes)})"
            coverage_summary = (
                f"{coverage_status} · 来源 {report.metrics.source_count} / "
                f"记录 {report.metrics.parsed_records} / 未覆盖 {report.metrics.uncovered_segments}"
            )
            issues = tuple(_build_actionable_issue(i) for i in report.issues)
            exit_code = int(report.exit_code)

        approved = (
            not self._closed
            and not self._busy
            and snapshot is not None
            and self._session.is_snapshot_valid(snapshot)
        )
        preview = snapshot.to_text() if approved and snapshot is not None else ""

        return DesktopViewState(
            input_revision=self._session.input_revision,
            policy_revision=self._session.policy_revision,
            busy=self._busy,
            closed=self._closed,
            envelope_format=self._envelope_format,
            active_source_index=active_idx,
            source_labels=labels,
            source_kinds=kinds,
            raw_view_visible=self._raw_view_visible,
            active_raw_text=raw_text,
            question_text=self._session.question,
            preview_text=preview,
            exit_code=exit_code,
            privacy_status=privacy_status,
            utility_status=utility_status,
            coverage_status=coverage_status,
            privacy_summary=privacy_summary,
            utility_summary=utility_summary,
            coverage_summary=coverage_summary,
            actionable_issues=issues,
            can_copy=approved,
            can_save=approved,
            status_banner=banner,
            clipboard_history_notice=CLIPBOARD_HISTORY_WARNING,
            last_export_result=self._last_export_result,
        )

    def _invalidate_ui(self, banner: str) -> DesktopViewState:
        self._busy = False
        self._last_export_result = None
        self._last_failed_action = None
        self._last_failed_dest = None
        self._state = self._build_state(banner=banner, report=None, snapshot=None)
        self._emit()
        return self._state

    def load_demo(self, *, run_verify: bool = True) -> DesktopViewState:
        """Load bundled synthetic 504 sources and route through the exact same PrepareSession."""
        gw_path = BUNDLED_CASE504_DIR / "gateway.jsonl"
        app_path = BUNDLED_CASE504_DIR / "app.jsonl"
        gw_text = gw_path.read_text(encoding="utf-8")
        app_text = app_path.read_text(encoding="utf-8")
        built = read_sources(
            [
                file_input(gw_path, declared_kind=InputKind.REQUEST_JSONL),
                file_input(app_path, declared_kind=InputKind.REQUEST_JSONL),
            ],
            question=DEMO_QUESTION,
        )
        self._entries = [
            SourceEntry("来源 1 · gateway.jsonl (合成)", InputKind.REQUEST_JSONL, gw_text, built[0]),
            SourceEntry("来源 2 · app.jsonl (合成)", InputKind.REQUEST_JSONL, app_text, built[1]),
        ]
        self._active_source_index = 0
        self._session.set_sources(built, synthetic_demo=True)
        self._session.set_question(DEMO_QUESTION)
        self._session.set_policy(allowed_basenames={"client.py"}, manual_annotations=())
        self._invalidate_ui("已加载合成 504 示例，正在通过真实核验服务检查…")
        if run_verify:
            self.run_prepare_sync()
        return self._state

    def select_explicit_files(
        self,
        *,
        declared_kinds: Sequence[InputKind] | None = None,
        run_verify: bool = False,
    ) -> DesktopViewState:
        """Load explicitly selected files via FilePickerAdapter + bounded ingest."""
        if self._file_picker is None:
            return self._state
        picked = tuple(self._file_picker.pick_files())
        if not picked:
            return self._state
        reqs = []
        raw_texts = []
        chosen_kinds: list[InputKind] = []
        for idx, p in enumerate(picked):
            raw_text = Path(p).read_text(encoding="utf-8")
            kind = (
                declared_kinds[idx]
                if declared_kinds is not None and idx < len(declared_kinds)
                else _guess_kind_for_path(Path(p), raw_text)
            )
            reqs.append(file_input(Path(p), declared_kind=kind))
            raw_texts.append(raw_text)
            chosen_kinds.append(kind)
        built = read_sources(reqs, question=self._session.question)
        self._entries = [
            SourceEntry(
                label=f"已选来源 {idx}",
                declared_kind=kind,
                raw_text=text,
                source_obj=src,
            )
            for idx, (kind, text, src) in enumerate(zip(chosen_kinds, raw_texts, built), 1)
        ]
        self._source_file_paths = [Path(p) for p in picked]
        self._active_source_index = 0
        self._session.set_sources(built, synthetic_demo=False)
        self._invalidate_ui(f"已加载 {len(built)} 份显式来源 · 请核验后导出")
        if run_verify:
            self.run_prepare_sync()
        return self._state

    def add_pasted_source(
        self,
        text: str,
        *,
        declared_kind: InputKind = InputKind.TERMINAL_TEXT,
        label: str | None = None,
    ) -> DesktopViewState:
        """Add an explicitly pasted source and immediately invalidate prior approval."""
        idx = len(self._entries) + 1
        src = read_sources([paste_input(text, declared_kind=declared_kind)])[0]
        self._entries.append(
            SourceEntry(
                label=label or f"粘贴来源 {idx}",
                declared_kind=declared_kind,
                raw_text=text,
                source_obj=src,
            )
        )
        self._active_source_index = len(self._entries) - 1
        self._rebuild_sources(synthetic_demo=False)
        return self._invalidate_ui("已新增来源 · 旧快照已失效，请重新核验")

    def edit_source(self, index: int, new_text: str) -> DesktopViewState:
        """Modify a source's text and immediately revoke copy/save approval."""
        if not self._entries:
            return self.add_pasted_source(new_text)
        if index < 0 or index >= len(self._entries):
            raise IndexError("source index out of range")
        old = self._entries[index]
        self._entries[index] = SourceEntry(
            label=old.label,
            declared_kind=old.declared_kind,
            raw_text=new_text,
            source_obj=old.source_obj,
        )
        self._active_source_index = index
        self._rebuild_sources(synthetic_demo=False)
        return self._invalidate_ui("输入内容已修改 · 已立即禁止复制与另存，请重新核验")

    def remove_source(self, index: int) -> DesktopViewState:
        """Delete one source and immediately invalidate prior approval."""
        if index < 0 or index >= len(self._entries):
            raise IndexError("source index out of range")
        del self._entries[index]
        self._active_source_index = max(0, min(self._active_source_index, len(self._entries) - 1))
        self._rebuild_sources(synthetic_demo=False)
        return self._invalidate_ui("已删除来源 · 旧结论与快照已立即失效")

    def select_source(self, index: int) -> DesktopViewState:
        if not self._entries:
            return self._state
        if index < 0 or index >= len(self._entries):
            raise IndexError("source index out of range")
        self._active_source_index = index
        self._state = self._build_state(
            banner=self._state.status_banner,
            report=self._session.last_report,
            snapshot=self._session.active_snapshot,
        )
        self._emit()
        return self._state

    def set_raw_view_visible(self, visible: bool) -> DesktopViewState:
        """Toggle on-demand raw source viewing locally without changing approval."""
        self._raw_view_visible = bool(visible)
        self._state = self._build_state(
            banner=self._state.status_banner,
            report=self._session.last_report,
            snapshot=self._session.active_snapshot,
        )
        self._emit()
        return self._state

    def edit_question(self, new_question: str) -> DesktopViewState:
        """Edit question/title and immediately revoke approval."""
        self._session.set_question(new_question)
        return self._invalidate_ui("问题标题已修改 · 已立即禁止复制与另存，请重新核验")

    def set_envelope_format(self, envelope_format: EnvelopeFormat) -> DesktopViewState:
        self._envelope_format = envelope_format
        self._session.set_envelope_format(envelope_format)
        return self._invalidate_ui("输出格式已切换 · 旧快照已失效，请重新核验")

    def add_manual_removal(
        self,
        *,
        source: int,
        record: int,
        line: int,
        start: int,
        end: int,
        category: FindingCategory = FindingCategory.UNCOVERED_TEXT,
    ) -> DesktopViewState:
        """Manually remove an unsupported/unknown or extra-protected span."""
        ann = ManualAnnotation(
            location=Location(
                source=source,
                record=record,
                line=line,
                span=TextSpan(start=start, end=end),
            ),
            action=PolicyAction.REMOVE,
            category=category,
        )
        self._session.add_manual_annotation(ann)
        return self._invalidate_ui("已添加手动删段/额外遮盖标注 · 请重新核验")

    def add_manual_annotation(self, annotation: ManualAnnotation) -> DesktopViewState:
        """Apply a manual review annotation; strictly forbids KEEP/ignore on high-risk categories."""
        if (
            annotation.action is PolicyAction.KEEP
            and annotation.category in HIGH_RISK_CATEGORIES
        ):
            raise ContractError("high_risk_keep_forbidden")
        self._session.add_manual_annotation(annotation)
        return self._invalidate_ui("已更新人工复核标注 · 请重新核验")

    def confirm_field_binding(
        self,
        *,
        request_fields: tuple[str, ...] | None = None,
        source_scopes: Mapping[int, str] | None = None,
        allowed_basenames: Collection[str] | None = None,
    ) -> DesktopViewState:
        """Confirm field bindings, request scopes, or allowlisted basenames."""
        cfg = (
            RequestJSONLConfig(request_fields=request_fields)
            if request_fields is not None
            else DEFAULT_REQUEST_CONFIG
        )
        self._session.set_policy(
            config=cfg if request_fields is not None else None,
            source_scopes=source_scopes,
            allowed_basenames=allowed_basenames,
        )
        return self._invalidate_ui("已确认字段归属/策略 · 旧快照已失效，请重新核验")

    def begin_prepare_task(self) -> tuple[PrepareToken, Callable[[], PrepareOutcome]]:
        """Start a prepare task returning (token, worker_fn) for thread or deterministic testing."""
        token = self._session.begin_prepare()
        self._busy = True
        self._state = self._build_state(
            banner="正在后台独立核验…",
            report=None,
            snapshot=None,
        )
        self._emit()

        # Snapshot immutable inputs for the worker so later UI edits cannot race!
        session = self._session

        def _worker() -> PrepareOutcome:
            return session.run_for_token(token)

        return token, _worker

    def apply_prepare_result(self, token: PrepareToken, outcome: PrepareOutcome) -> bool:
        """Main-thread completion handler gated strictly by liveness and revision match."""
        if self._closed:
            return False
        accepted = self._session.commit_prepare(token, outcome)
        if not accepted:
            return False
        self._busy = False
        if outcome.approved and outcome.snapshot is not None:
            banner = "核验通过（退出码 0）· 已锁定不可变快照，可复制或另存"
        elif outcome.exit_code == int(ExitCode.FAIL):
            banner = "核验拦截（退出码 1）· 发现隐私残留或语义错配，禁止导出"
        elif outcome.exit_code == int(ExitCode.ERROR):
            banner = "输入或格式错误（退出码 2）· 请修正输入后重试"
        else:
            banner = "待人工复核（退出码 3）· 存在未覆盖段或证据不足，请按提示处理"
        self._state = self._build_state(
            banner=banner,
            report=outcome.report,
            snapshot=outcome.snapshot,
        )
        self._emit()
        return True

    def run_prepare_sync(self) -> PrepareOutcome:
        """Synchronous prepare execution (useful for deterministic headless verification)."""
        token, worker = self.begin_prepare_task()
        outcome = worker()
        self.apply_prepare_result(token, outcome)
        return outcome

    def run_prepare_async(self) -> threading.Thread:
        """Run prepare on a background worker thread and marshal completion to main thread."""
        token, worker = self.begin_prepare_task()

        def _bg() -> None:
            outcome = worker()
            self._dispatcher.dispatch(lambda: self.apply_prepare_result(token, outcome))

        t = threading.Thread(target=_bg, daemon=True)
        t.start()
        return t

    def copy_verified_snapshot_detailed(self, *, confirmed: bool = True) -> ExportResult:
        """Copy exact UTF-8 text of the active VerifiedSnapshot without re-rendering."""
        if not confirmed:
            res = ExportResult(
                ok=False,
                action="copy",
                code="confirmation_required",
                message="未确认复制：未对剪贴板产生任何副作用。",
                can_retry=False,
            )
            return res
        snap = self._session.active_snapshot
        if self._closed or self._busy or not self._session.is_snapshot_valid(snap):
            res = ExportResult(
                ok=False,
                action="copy",
                code="snapshot_unavailable",
                message="当前无有效的已验快照（可能已过期、被阻断或已清空），禁止复制。",
                can_retry=False,
            )
            self._last_export_result = res
            self._last_failed_action = None
            self._last_failed_dest = None
            self._state = self._build_state(
                banner=res.message,
                report=self._session.last_report,
                snapshot=self._session.active_snapshot,
            )
            self._emit()
            return res
        assert snap is not None
        decoded = snap.to_text()
        try:
            self._clipboard.write_text(decoded)
        except Exception:
            res = ExportResult(
                ok=False,
                action="copy",
                code="clipboard_write_error",
                message="剪贴板写入失败（clipboard_write_error）：可点击重试，或改用“另存已验文件”。",
                can_retry=True,
            )
            self._last_export_result = res
            self._last_failed_action = "copy"
            self._last_failed_dest = None
            self._state = self._build_state(
                banner=res.message,
                report=self._session.last_report,
                snapshot=snap,
            )
            self._emit()
            return res

        res = ExportResult(
            ok=True,
            action="copy",
            code="copied",
            message=f"已复制已验快照（{snap.byte_length} 字节）。{CLIPBOARD_HISTORY_WARNING}",
            can_retry=False,
            byte_length=snap.byte_length,
        )
        self._last_export_result = res
        self._last_failed_action = None
        self._last_failed_dest = None
        self._state = self._build_state(
            banner=res.message,
            report=self._session.last_report,
            snapshot=snap,
        )
        self._emit()
        return res

    def copy_verified_snapshot(self, *, confirmed: bool = True) -> bool:
        """Copy ONLY the currently valid VerifiedSnapshot without re-rendering."""
        return self.copy_verified_snapshot_detailed(confirmed=confirmed).ok

    def save_verified_snapshot(
        self,
        dest_path: Path | str,
        *,
        confirmed: bool = True,
        opener=None,
    ) -> ExportResult:
        """Exclusively save exact bytes of the active VerifiedSnapshot without re-rendering."""
        if not confirmed:
            return ExportResult(
                ok=False,
                action="save",
                code="confirmation_required",
                message="未确认另存：未对文件系统产生任何副作用。",
                can_retry=False,
            )
        snap = self._session.active_snapshot
        if self._closed or self._busy or not self._session.is_snapshot_valid(snap):
            res = ExportResult(
                ok=False,
                action="save",
                code="snapshot_unavailable",
                message="当前无有效的已验快照（可能已过期、被阻断或已清空），禁止另存。",
                can_retry=False,
            )
            self._last_export_result = res
            self._last_failed_action = None
            self._last_failed_dest = None
            self._state = self._build_state(
                banner=res.message,
                report=self._session.last_report,
                snapshot=self._session.active_snapshot,
            )
            self._emit()
            return res
        assert snap is not None
        try:
            target = Path(dest_path)
            ensure_output_not_input(target, self._source_file_paths)
            write_exclusive_bytes(target, snap.payload_bytes, opener=opener)
        except ContractError as exc:
            res = ExportResult(
                ok=False,
                action="save",
                code=exc.code,
                message=f"另存失败（{exc.code}）：原文件未被覆盖，请更换新路径后重试。",
                can_retry=True,
            )
            self._last_export_result = res
            self._last_failed_action = "save"
            self._last_failed_dest = Path(dest_path)
            self._state = self._build_state(
                banner=res.message,
                report=self._session.last_report,
                snapshot=snap,
            )
            self._emit()
            return res
        except Exception:
            res = ExportResult(
                ok=False,
                action="save",
                code="output_write_error",
                message="另存失败（output_write_error）：可更换路径或检查权限后重试。",
                can_retry=True,
            )
            self._last_export_result = res
            self._last_failed_action = "save"
            self._last_failed_dest = Path(dest_path)
            self._state = self._build_state(
                banner=res.message,
                report=self._session.last_report,
                snapshot=snap,
            )
            self._emit()
            return res

        res = ExportResult(
            ok=True,
            action="save",
            code="saved",
            message=f"已独占另存已验快照（{snap.byte_length} 字节，按原字节写入）。",
            can_retry=False,
            byte_length=snap.byte_length,
        )
        self._last_export_result = res
        self._last_failed_action = None
        self._last_failed_dest = None
        self._state = self._build_state(
            banner=res.message,
            report=self._session.last_report,
            snapshot=snap,
        )
        self._emit()
        return res

    def retry_last_export(
        self,
        *,
        dest_path: Path | str | None = None,
        opener=None,
    ) -> ExportResult:
        """Retry the last failed copy or save ONLY if the same VerifiedSnapshot is still valid."""
        action = self._last_failed_action
        if action == "copy":
            return self.copy_verified_snapshot_detailed(confirmed=True)
        if action == "save":
            chosen = dest_path if dest_path is not None else self._last_failed_dest
            if chosen is None:
                return ExportResult(
                    ok=False,
                    action="save",
                    code="no_retry_target",
                    message="无待重试的保存目标。",
                    can_retry=False,
                )
            return self.save_verified_snapshot(chosen, confirmed=True, opener=opener)
        return ExportResult(
            ok=False,
            action="copy",
            code="no_retry_pending",
            message="当前没有可重试的失败操作。",
            can_retry=False,
        )

    def clear(self) -> DesktopViewState:
        """Clear all loaded sources, manual annotations, preview, export history, and snapshot."""
        self._entries.clear()
        self._source_file_paths.clear()
        self._active_source_index = 0
        self._raw_view_visible = False
        self._busy = False
        self._last_export_result = None
        self._last_failed_action = None
        self._last_failed_dest = None
        self._session.clear()
        self._state = self._build_state(
            banner="已清空全部内容、历史与已验快照（未读取剪贴板）",
            report=None,
            snapshot=None,
        )
        self._emit()
        return self._state

    def close(self) -> None:
        """Mark window closed and permanently drop any future late worker updates."""
        self._closed = True
        self._busy = False
        self._last_export_result = None
        self._last_failed_action = None
        self._last_failed_dest = None
        self._session.clear()
        self._entries.clear()
        self._source_file_paths.clear()
        self._state = self._build_state(banner="窗口已关闭", report=None, snapshot=None)


class _TkDispatcher:
    def __init__(self, root: object) -> None:
        self._root = root

    def dispatch(self, callback: Callable[[], None]) -> None:
        try:
            self._root.after(0, callback)  # type: ignore[attr-defined]
        except Exception:
            pass


def create_tk_desktop_app(
    *,
    clipboard: ClipboardAdapter | None = None,
    file_picker: FilePickerAdapter | None = None,
    withdraw: bool = False,
) -> tuple[object, DesktopAppController]:
    """Create thin Tk desktop window wired to DesktopAppController (lazy tkinter import)."""
    import tkinter as tk
    from tkinter import ttk

    from .desktop_proto import TkClipboardAdapter

    root = tk.Tk()
    if withdraw:
        root.withdraw()
    root.title("TraceVeil V2 · 独立核验工作台")
    root.geometry("1040x680")

    active_clipboard: ClipboardAdapter = (
        clipboard if clipboard is not None else TkClipboardAdapter(root)
    )
    banner_var = tk.StringVar(value="")
    privacy_var = tk.StringVar(value="")
    utility_var = tk.StringVar(value="")
    coverage_var = tk.StringVar(value="")
    question_var = tk.StringVar(value="")
    updating_ui = False

    controller_ref: list[DesktopAppController] = []

    top_bar = ttk.Frame(root, padding=8)
    top_bar.pack(fill="x")
    ttk.Button(top_bar, text="加载 504 合成示例", command=lambda: controller_ref[0].load_demo()).pack(side="left", padx=4)
    ttk.Button(top_bar, text="重新核验", command=lambda: controller_ref[0].run_prepare_async()).pack(side="left", padx=4)
    ttk.Button(
        top_bar,
        text="按需查看/隐藏原文",
        command=lambda: controller_ref[0].set_raw_view_visible(not controller_ref[0].state.raw_view_visible),
    ).pack(side="left", padx=4)
    copy_btn = ttk.Button(
        top_bar,
        text="复制已验快照",
        command=lambda: controller_ref[0].copy_verified_snapshot(),
        state="disabled",
    )
    copy_btn.pack(side="left", padx=4)
    ttk.Button(top_bar, text="清空", command=lambda: controller_ref[0].clear()).pack(side="left", padx=4)

    ttk.Label(root, textvariable=banner_var, padding=(10, 4)).pack(fill="x")

    panes = ttk.PanedWindow(root, orient="horizontal")
    panes.pack(fill="both", expand=True, padx=8, pady=4)

    left_frame = ttk.Frame(panes, padding=4)
    source_text = tk.Text(left_frame, wrap="none", height=18)
    source_text.pack(fill="both", expand=True)
    panes.add(left_frame, weight=1)

    right_frame = ttk.Frame(panes, padding=4)
    question_entry = ttk.Entry(right_frame, textvariable=question_var)
    question_entry.pack(fill="x", pady=(0, 4))
    preview_text = tk.Text(right_frame, wrap="none", height=18)
    preview_text.pack(fill="both", expand=True)
    panes.add(right_frame, weight=1)

    bottom = ttk.Frame(root, padding=8)
    bottom.pack(fill="x")
    ttk.Label(bottom, textvariable=privacy_var).pack(anchor="w")
    ttk.Label(bottom, textvariable=utility_var).pack(anchor="w")
    ttk.Label(bottom, textvariable=coverage_var).pack(anchor="w")

    class _View:
        def render(self, state: DesktopViewState) -> None:
            nonlocal updating_ui
            if state.closed:
                return
            updating_ui = True
            try:
                banner_var.set(state.status_banner)
                privacy_var.set(f"隐私 [{state.privacy_status}]: {state.privacy_summary}")
                utility_var.set(f"线索 [{state.utility_status}]: {state.utility_summary}")
                coverage_var.set(f"覆盖 [{state.coverage_status}]: {state.coverage_summary}")
                if question_var.get() != state.question_text:
                    question_var.set(state.question_text)
                if source_text.get("1.0", "end-1c") != state.active_raw_text:
                    source_text.delete("1.0", "end")
                    source_text.insert("1.0", state.active_raw_text)
                if preview_text.get("1.0", "end-1c") != state.preview_text:
                    preview_text.delete("1.0", "end")
                    preview_text.insert("1.0", state.preview_text)
                copy_btn.configure(state="normal" if state.can_copy else "disabled")
            finally:
                updating_ui = False

    def _on_close() -> None:
        if controller_ref:
            controller_ref[0].close()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", _on_close)

    controller = DesktopAppController(
        active_clipboard,
        file_picker=file_picker,
        view=_View(),
        dispatcher=_TkDispatcher(root),
    )
    controller_ref.append(controller)
    root.update_idletasks()
    return root, controller
