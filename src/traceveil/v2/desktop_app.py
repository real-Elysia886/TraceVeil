"""Desktop editing and export for independently verified share bytes.

Tk stays optional. Only explicit user actions read files or write the clipboard.
The session owns the inputs, pending work and export approval.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from queue import Empty, SimpleQueue
import json
import re
import threading
from typing import TYPE_CHECKING, Collection, Mapping, Protocol, Sequence

if TYPE_CHECKING:
    import tkinter as tk
    from .brief_desktop import BriefPreview, BriefWindow

from .adapter_jsonl import RequestJSONLConfig, adapt_jsonl_source
from .contracts import (
    physical_lines,
    AuditReport,
    ContractError,
    EnvelopeFormat,
    ExitCode,
    FindingCategory,
    InputKind,
    IssueRef,
    LocalDiagnosticQuery,
    Location,
    QueryKind,
    ShareRecord,
    MAX_SOURCES,
    MAX_TOTAL_INPUT_BYTES,
    PolicyAction,
    SectionStatus,
    Source,
    TextSpan,
    RecordKind,
    parse_candidate_bytes,
    validate_source_batch,
)
from .demo_sample import BUNDLED_CASE504_DIR, DEMO_ALLOWED_BASENAMES, DEMO_QUESTION
from .desktop_layout import fit_window
from .desktop_proto import ClipboardAdapter, FilePickerAdapter
from .detect_entities import is_request_identifier
from .ingest import SOURCE_ENCODINGS, file_input, paste_input, read_sources
from .policy import HIGH_RISK_CATEGORIES, ManualAnnotation
from .query_guidance import HTTP_GAPS, HTTP_ID_GAPS, MODULE_GAP, at_source, http_gap_guidance
from .safe_io import ensure_output_not_input, write_exclusive_bytes
from .service import AuditOutcome, PrepareOutcome, PrepareSession, PrepareToken, VerifiedSnapshot
from .candidate_parser import ParsedCandidateRecord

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
    """Presentation and overwrite protection only. Source content lives in the session."""

    label: str
    path: Path | None = None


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
    input_kind: InputKind = InputKind.UNKNOWN
    query_mode: str = "default"
    query_summary: str = "默认核验"
    retained_clues: tuple[str, ...] = ()
    first_difference: str = "无"
    next_step_guidance: str = ""
    query_error: str | None = None
    question_error: str | None = None
    status_input_text: str = "504"
    modules_input_text: str = ""


def _guess_kind_for_path(path: Path, text: str) -> InputKind:
    suffix = path.suffix.lower()
    if suffix in (".jsonl", ".ndjson"):
        return InputKind.REQUEST_JSONL
    if "Traceback (most recent call last):" in text:
        return InputKind.PYTHON_TRACEBACK
    # Pasted request logs have no filename suffix.  Detect JSONL conservatively
    # from the first non-empty lines so the visible HTTP query controls use the
    # same request adapter as an explicitly selected .jsonl file.
    non_empty = [line for line in physical_lines(text) if line.strip()]
    if non_empty:
        try:
            decoded = [json.loads(line) for line in non_empty[:3]]
        except (TypeError, ValueError, RecursionError):
            decoded = []
        if decoded and all(isinstance(row, dict) for row in decoded):
            return InputKind.REQUEST_JSONL
    return InputKind.TERMINAL_TEXT


def _build_actionable_issue(issue: IssueRef, query_kind: QueryKind = QueryKind.DEFAULT) -> ActionableIssue:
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
    elif issue.code in HTTP_GAPS:
        guidance = http_gap_guidance(issue)
    elif issue.code == "query_evidence_missing" and query_kind is QueryKind.MISSING_MODULE:
        guidance = at_source(issue, MODULE_GAP)
    elif issue.code == "no_valid_original_query_results":
        guidance = "没有找到完整的请求关联。请核对状态码、请求标识和应用记录。"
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


def _http_clues(
    records: Sequence[ShareRecord | ParsedCandidateRecord], target: int,
) -> Iterator[tuple[int, int, str]]:
    requests = {
        record.fields["request"] for record in records
        if record.kind == RecordKind.REQUEST_GATEWAY
        and record.fields.get("status") == target
        and is_request_identifier(record.fields.get("request"))
    }
    for record in records:
        if record.kind not in (RecordKind.REQUEST_RECORD, RecordKind.REQUEST_APP):
            continue
        fields = record.fields
        status, line = fields.get("status"), fields.get("line")
        request = fields.get("request")
        linked = (
            record.kind == RecordKind.REQUEST_APP and status is None
            and is_request_identifier(request) and request in requests
        )
        if type(line) is int and (status == target or linked):
            yield record.source, line, fields.get("event") or fields.get("error") or "HTTP 关联事件"


def _retained_clues(records: Sequence[ShareRecord], query: LocalDiagnosticQuery) -> tuple[str, ...]:
    """Local explanation of the approved bytes. Never add it to the export."""
    if query.kind is not QueryKind.MISSING_MODULE:
        target = query.status_filter or 504
        clues = tuple(
            f"来源 {source} · 第 {line} 行 · {label} (HTTP {target})"
            for source, line, label in _http_clues(records, target)
        )
        if clues:
            return clues

    # An exception refers to the last frame of its own chain and source.
    frames = {
        (rec.source, rec.fields.get("chain_index")): rec.fields.get("line")
        for rec in records if rec.kind is RecordKind.TRACEBACK_FRAME
    }
    modules, fallback = [], []
    for record in records:
        fields = record.fields
        where = f"来源 {record.source}"
        if record.kind is RecordKind.TRACEBACK_EXCEPTION:
            line = frames.get((record.source, fields.get("chain_index")))
            if line is not None:
                where += f" · 第 {line} 行"
            if query.kind is QueryKind.MISSING_MODULE and fields.get("missing_module"):
                modules.append(f"{where} · 缺包 {fields['missing_module']}")
            fallback.append(f"{where} · {fields.get('exception_type', '异常线索')}")
        elif record.kind is RecordKind.TERMINAL_LINE and "line" in fields:
            detail = fields.get("error") or fields.get("status") or fields.get("text") or "终端线索"
            fallback.append(f"{where} · 第 {fields['line']} 行 · {detail}")
    return tuple(modules or fallback)


def _issue_location(issue: IssueRef | ActionableIssue) -> str:
    parts = []
    if issue.source is not None:
        parts.append(f"来源 {issue.source}")
    if issue.line is not None:
        parts.append(f"第 {issue.line} 行")
    elif issue.record is not None:
        parts.append(f"第 {issue.record} 条")
    return " · ".join(parts)


class DesktopAppController:
    """Connect the session to local editing, display and export actions."""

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
        # A caller may clear the public session and immediately switch query
        # modes, before the next render could discard the previous drafts.
        self._session = PrepareSession(on_clear=self._on_session_clear)
        self._closed = False
        self._displayed_snapshot: VerifiedSnapshot | None = None
        self._displayed_report: AuditReport | None = None
        self._reset_view()
        self._refresh("就绪 · 请显式选择文件、粘贴文本或加载合成 504 示例（启动时不读取剪贴板或历史）")

    @property
    def state(self) -> DesktopViewState:
        if (
            self._session.input_revision != self._state.input_revision
            or self._session.policy_revision != self._state.policy_revision
            or self._session.busy != self._state.busy
            or self.active_snapshot is not self._displayed_snapshot
            or self.last_report is not self._displayed_report
        ):
            self._reset_feedback()
            self._refresh("会话状态已更新 · 已同步当前核验结果")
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

    @property
    def query(self) -> LocalDiagnosticQuery:
        """Current local-only diagnostic query configuration."""
        return self._session.query

    def _emit(self) -> None:
        if not self._closed and self._view is not None:
            self._view.render(self._state)

    def _reset_view(self) -> None:
        self._entries: tuple[SourceEntry, ...] = ()
        self._entry_sources: tuple[Source, ...] = ()
        self._active_source_index = 0
        self._default_input_kind = InputKind.UNKNOWN
        self._raw_view_visible = False
        self._status_input_text = "504"
        self._modules_input_text = ""
        self._reset_feedback()

    def _on_session_clear(self) -> None:
        self._reset_view()
        self._refresh("会话已清空 · 未读取剪贴板")

    def _leave_demo_context(self) -> None:
        if self._session.question == DEMO_QUESTION:
            self._session.set_question("")
        if self._session.allowed_basenames == DEMO_ALLOWED_BASENAMES:
            self._session.set_policy(allowed_basenames=())

    def _set_sources(
        self, sources: Sequence[Source], entries: tuple[SourceEntry, ...], *, synthetic_demo: bool = False,
    ) -> None:
        if self._session.synthetic_demo and not synthetic_demo:
            self._leave_demo_context()
        self._session.set_sources(sources, synthetic_demo=synthetic_demo)
        self._entry_sources = self._session.sources
        self._entries = entries

    def _source_entries(self) -> tuple[SourceEntry, ...]:
        """Keep paths and labels only for sources still present in the public session."""
        sources = self._session.sources
        if sources is self._entry_sources:
            return self._entries
        if not sources:
            self._reset_view()
            return ()
        self._entries = tuple(
            self._entries[i] if i < len(self._entry_sources) and self._entry_sources[i] is source
            else SourceEntry(source.label)
            for i, source in enumerate(sources)
        )
        self._entry_sources = sources
        self._active_source_index = min(self._active_source_index, len(sources) - 1)
        self._raw_view_visible = False
        self._default_input_kind = sources[0].declared_kind
        return self._entries

    def _reset_feedback(self) -> None:
        self._last_export_result: ExportResult | None = None
        self._last_failed_dest: Path | None = None
        self._difference_override: str | None = None

    def _refresh(self, banner: str) -> DesktopViewState:
        if self.active_snapshot is not self._displayed_snapshot:
            self._last_export_result = None
            self._last_failed_dest = None
        self._state = self._build_state(banner=banner)
        self._displayed_report = self.last_report
        self._emit()
        return self._state

    def _reset_session_for_new_input(self) -> None:
        envelope = self._session.envelope_format
        self._session.clear()
        if envelope is not self._session.envelope_format:
            self._session.set_envelope_format(envelope)

    def _clear_sources_after_ingest_error(
        self,
        code: str,
        *,
        source_index: int | None = None,
    ) -> DesktopViewState:
        """Clear stale input and expose only a fixed, source-indexed error."""
        self._active_source_index = 0
        self._raw_view_visible = False
        self._set_sources((), ())
        where = f"来源 {source_index}" if source_index is not None else "来源集合"
        if code in {'invalid_utf8', 'source_bom_required', 'source_encoding_mismatch'}:
            return self._invalidate_ui(
                f'{where} 编码不匹配（{code}）· 旧快照已作废。默认读取 UTF-8，其他格式请用“按编码打开”。'
            )
        return self._invalidate_ui(
            f"{where} 输入内容无效或超过限制（{code}）· 旧快照已作废，请修正后重试"
        )

    def _build_state(self, *, banner: str) -> DesktopViewState:
        report = self._session.last_report
        snapshot = self.active_snapshot
        labels = tuple(e.label for e in self._source_entries())
        kinds = tuple(source.declared_kind for source in self._session.sources)
        active_idx = self._active_source_index
        raw_text = (
            self._session.sources[active_idx].raw_text
            if (self._raw_view_visible and labels)
            else ("[原值默认隐藏：点击“按需查看原文”后仅本地展示]" if labels else "")
        )

        if report is None:
            privacy_status = SectionStatus.NA
            utility_status = SectionStatus.NA
            coverage_status = SectionStatus.NA
            privacy_summary = "待核验"
            utility_summary = "待核验"
            coverage_summary = f"已加载 {len(labels)} 份来源（尚未核验）" if labels else "未选择来源"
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
            issues = tuple(
                _build_actionable_issue(issue, self.query.kind)
                for issue in report.issues
                if issue.severity != "info"
            )
            exit_code = int(report.exit_code)

        approved = not self._closed and self._session.is_snapshot_valid(snapshot)
        preview, retained = "", ()
        if approved and snapshot is not None:
            if snapshot is self._displayed_snapshot:
                preview, retained = self._state.preview_text, self._state.retained_clues
            else:
                preview = snapshot.to_text()
                retained = _retained_clues(parse_candidate_bytes(snapshot.payload_bytes).records, self.query)
        self._displayed_snapshot = snapshot if approved else None

        query_summary = "默认 504 最小化"
        if self._session.query_error is not None:
            query_summary = "查询条件无效"
        elif self._session.query.kind is QueryKind.HTTP_STATUS:
            self._status_input_text = str(self._session.query.status_filter)
            query_summary = f"HTTP 状态 {self._session.query.status_filter}"
        elif self._session.query.kind is QueryKind.MISSING_MODULE:
            if self._parse_modules(self._modules_input_text) != self.query.allowed_modules:
                self._modules_input_text = ", ".join(sorted(self.query.allowed_modules))
            query_summary = f"Python 缺包（已授权 {len(self._session.query.allowed_modules)} 个模块）"
        first_difference = self._difference_override or "无"
        fail_issue = next((i for i in issues if i.severity == "fail"), None)
        if fail_issue is not None and self._difference_override is None:
            first_difference = (
                f"{_issue_location(fail_issue) or '候选记录'} · {fail_issue.code} · "
                "候选内容与来源期望不符，请核对该位置。"
            )
        next_step = ""
        if report is not None and report.exit_code == ExitCode.REVIEW:
            gap = next((i for i in issues if i.code in HTTP_GAPS or (
                self.query.kind is QueryKind.MISSING_MODULE and i.code == "query_evidence_missing"
            )), None)
            if gap is not None:
                next_step = gap.guidance
            elif self._session.query.kind is QueryKind.HTTP_STATUS:
                next_step = "请检查状态码是否与日志匹配，再重新核验。"
            elif self._session.query.kind is QueryKind.MISSING_MODULE:
                next_step = MODULE_GAP
            else:
                next_step = "请补充或修正本地线索后重新核验，再导出。"

        return DesktopViewState(
            input_revision=self._session.input_revision,
            policy_revision=self._session.policy_revision,
            busy=self._session.busy,
            closed=self._closed,
            envelope_format=self._session.envelope_format,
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
            input_kind=self._default_input_kind,
            query_mode=self._session.query.kind.value,
            query_summary=query_summary,
            retained_clues=retained,
            first_difference=first_difference,
            next_step_guidance=next_step,
            query_error=self._session.query_error,
            question_error=self._session.question_error,
            status_input_text=self._status_input_text,
            modules_input_text=self._modules_input_text,
        )

    def _invalidate_ui(self, banner: str) -> DesktopViewState:
        self._reset_feedback()
        return self._refresh(banner)

    def load_demo(self, *, run_verify: bool = True) -> DesktopViewState:
        """Load an independent demo without inheriting bindings, drafts or local policy."""
        self._reset_session_for_new_input()
        paths = (BUNDLED_CASE504_DIR / "gateway.jsonl", BUNDLED_CASE504_DIR / "app.jsonl")
        try:
            sources = read_sources(
                [file_input(path, declared_kind=InputKind.REQUEST_JSONL) for path in paths],
                question=DEMO_QUESTION,
            )
        except ContractError as exc:
            return self._clear_sources_after_ingest_error(exc.code, source_index=exc.source)
        entries = tuple(SourceEntry(f"来源 {i} · {path.name} (合成)", path) for i, path in enumerate(paths, 1))
        self._session.set_policy(allowed_basenames={"client.py"})
        self._set_sources(sources, entries, synthetic_demo=True)
        self._session.set_question(DEMO_QUESTION)
        self._refresh("已加载合成 504 示例 · 请核验后导出")
        if run_verify:
            self.run_prepare_sync()
        return self._state

    def select_explicit_files(
        self,
        *,
        declared_kinds: Sequence[InputKind] | None = None,
        run_verify: bool = False,
        encoding: str = 'utf-8',
    ) -> DesktopViewState:
        """Load explicitly selected files via FilePickerAdapter + bounded ingest."""
        if self._file_picker is None:
            return self.state
        picked = tuple(self._file_picker.pick_files())
        if not picked:
            return self.state
        if self._session.synthetic_demo:
            self._reset_session_for_new_input()
        if len(picked) > MAX_SOURCES:
            return self._clear_sources_after_ingest_error(
                "source_limit_exceeded", source_index=MAX_SOURCES + 1
            )

        paths = [Path(p) for p in picked]
        try:
            sources = read_sources(
                [file_input(path) for path in paths],
                question="" if self._session.question_error else self._session.question,
                encoding=encoding,
            )
            kinds = list(declared_kinds or ())
            if len(kinds) == 1:
                kinds *= len(paths)
            built = []
            for index, (path, src) in enumerate(zip(paths, sources)):
                kind = kinds[index] if index < len(kinds) else InputKind.UNKNOWN
                if kind is InputKind.UNKNOWN:
                    kind = _guess_kind_for_path(path, src.raw_text)
                built.append(replace(src, declared_kind=kind))
            suffix = f' · {encoding.upper()} 转 UTF-8' if encoding != 'utf-8' else ''
            entries = tuple(SourceEntry(f"已选来源 {i}{suffix}", path) for i, path in enumerate(paths, 1))
            self._set_sources(built, entries)
        except ContractError as exc:
            return self._clear_sources_after_ingest_error(exc.code, source_index=exc.source)
        self._active_source_index = 0
        self._raw_view_visible = False
        self._default_input_kind = built[0].declared_kind
        self._invalidate_ui(f"已加载 {len(built)} 份显式来源 · 请核验后导出")
        if run_verify:
            self.run_prepare_sync()
        return self._state

    def add_pasted_source(
        self,
        text: str,
        *,
        declared_kind: InputKind | None = None,
        label: str | None = None,
    ) -> DesktopViewState:
        if self._session.synthetic_demo:
            self._reset_session_for_new_input()
        index = len(self._source_entries())
        if index >= MAX_SOURCES:
            return self._clear_sources_after_ingest_error("source_limit_exceeded", source_index=index + 1)
        kind = self._default_input_kind if declared_kind is None else declared_kind
        return self._set_source_text(index, text, kind, "已新增来源 · 旧快照已失效，请重新核验", label=label)

    def _set_source_text(
        self, index: int, text: str, kind: InputKind, banner: str, *, label: str | None = None,
    ) -> DesktopViewState:
        sources = list(self._session.sources)
        entries = self._source_entries()
        if index == len(sources):
            entries = (*entries, SourceEntry(label or f"粘贴来源 {index + 1}"))
        try:
            source, = read_sources([paste_input(text, declared_kind=kind)])
            sources[index:index + 1] = [replace(source, source_id=index + 1, label=f"source-{index + 1}")]
            self._set_sources(sources, entries)
        except ContractError as exc:
            return self._clear_sources_after_ingest_error(exc.code, source_index=index + 1)
        self._active_source_index = index
        return self._invalidate_ui(banner)

    def set_input_kind(self, declared_kind: InputKind | str) -> DesktopViewState:
        """A type change reuses the exact text and byte boundaries already ingested."""
        try:
            kind = InputKind(declared_kind)
        except (TypeError, ValueError):
            return self._clear_sources_after_ingest_error("invalid_input_kind")
        sources = [replace(src, declared_kind=kind) for src in self._session.sources]
        self._set_sources(sources, self._source_entries())
        self._default_input_kind = kind
        return self._invalidate_ui(f"输入类型已切换为 {kind} · 请重新核验")

    def edit_source(self, index: int, new_text: str) -> DesktopViewState:
        if not self._session.sources:
            return self.add_pasted_source(new_text)
        if not 0 <= index < len(self._session.sources):
            raise IndexError("source index out of range")
        return self._set_source_text(
            index, new_text, self._session.sources[index].declared_kind, "输入内容已修改 · 请重新核验",
        )

    def remove_source(self, index: int) -> DesktopViewState:
        if not 0 <= index < len(self._session.sources):
            raise IndexError("source index out of range")
        entries = self._source_entries()
        sources = list(self._session.sources)
        del sources[index]
        for i in range(index, len(sources)):
            sources[i] = replace(sources[i], source_id=i + 1, label=f"source-{i + 1}")
        self._set_sources(sources, entries[:index] + entries[index + 1:])
        self._active_source_index = max(0, min(self._active_source_index, len(sources) - 1))
        return self._invalidate_ui("已删除来源 · 旧结论与快照已立即失效")

    def select_source(self, index: int) -> DesktopViewState:
        if not self._session.sources:
            return self.state
        if index < 0 or index >= len(self._session.sources):
            raise IndexError("source index out of range")
        self._active_source_index = index
        # Revoke the underlying session snapshot, not only the rendered view.
        self._session.set_sources(self._session.sources, synthetic_demo=self._session.synthetic_demo)
        return self._invalidate_ui("已切换来源 · 旧快照已失效，请重新核验")

    def set_raw_view_visible(self, visible: bool) -> DesktopViewState:
        """Toggle on-demand raw source viewing locally without changing approval."""
        banner = self.state.status_banner
        self._raw_view_visible = bool(visible)
        return self._refresh(banner)

    def edit_question(self, new_question: str) -> DesktopViewState:
        try:
            self._session.set_question(new_question)
        except ContractError as exc:
            return self._invalidate_ui(f"问题标题无效（{exc.code}）· 旧快照已作废，请修正后重新核验")
        return self._invalidate_ui("问题标题已修改 · 已立即禁止复制与另存，请重新核验")

    def set_query_mode(self, mode: str | QueryKind) -> DesktopViewState:
        aliases = {
            "默认（504 最小化）": QueryKind.DEFAULT,
            "默认 504 最小化": QueryKind.DEFAULT,
            "HTTP 状态排查": QueryKind.HTTP_STATUS,
            "Python 缺包排查": QueryKind.MISSING_MODULE,
        }
        try:
            if isinstance(mode, QueryKind):
                kind = mode
            else:
                raw_mode = str(mode)
                kind = aliases[raw_mode] if raw_mode in aliases else QueryKind(raw_mode)
        except (TypeError, ValueError):
            return self._set_query_error("invalid_query_mode", "本地查询模式无效，旧快照已作废")
        if kind is QueryKind.HTTP_STATUS:
            return self.set_http_status(self._status_input_text)
        if kind is QueryKind.MISSING_MODULE:
            return self.set_allowed_modules(self._modules_input_text)
        return self.set_local_query(LocalDiagnosticQuery())

    @staticmethod
    def _parse_modules(modules: Collection[str] | str) -> frozenset[str]:
        if type(modules) is str:
            names = [part for part in re.split(r"[\s,]+", modules.strip()) if part]
        else:
            names = list(modules)
        return frozenset(names)

    def _set_query_error(self, code: str, message: str) -> DesktopViewState:
        if code == "invalid_status_filter":
            query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=504)
        elif code == "invalid_allowed_modules":
            query = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset())
        else:
            query = self._session.query
        self._session.set_query(query, error=code)
        return self._invalidate_ui(message)

    def set_http_status(self, status: int | str) -> DesktopViewState:
        self._status_input_text = str(status)
        try:
            parsed = int(status) if type(status) is str and re.fullmatch(r"[0-9]+", status) else status
            query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=parsed)
        except (ValueError, ContractError):
            return self._set_query_error("invalid_status_filter", "状态码无效（请输入 100..599），旧快照已作废")
        self._session.set_query(query)
        return self._invalidate_ui("本地状态条件已修改 · 旧快照已失效")

    def set_allowed_modules(self, modules: Collection[str] | str) -> DesktopViewState:
        self._modules_input_text = modules if type(modules) is str else ", ".join(str(item) for item in modules)
        try:
            parsed = self._parse_modules(modules)
            query = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=parsed)
        except (ContractError, TypeError):
            return self._set_query_error("invalid_allowed_modules", "允许模块名无效，请使用点分 Python 标识符，旧快照已作废")
        self._session.set_query(query)
        return self._invalidate_ui("本地模块授权已修改 · 旧快照已失效")

    def set_local_query(self, query: LocalDiagnosticQuery) -> DesktopViewState:
        self._session.set_query(query)
        return self._invalidate_ui("本地查询条件已修改 · 旧快照已失效")

    def invalidate_query_input(
        self,
        message: str = "本地查询条件无效，旧快照已作废",
        *,
        code: str = "invalid_query_mode",
    ) -> DesktopViewState:
        """Revoke exportability after an invalid UI-only query edit."""
        return self._set_query_error(code, message)

    @staticmethod
    def _source_http_app_line_counts(
        sources: Sequence[Source],
        config: RequestJSONLConfig,
        target_status: int,
        source_scopes: Mapping[int, str],
    ) -> Counter[tuple[int, int]]:
        """Derive target-status source lines directly from ingested JSONL."""
        counts: Counter[tuple[int, int]] = Counter()
        targets = set()
        source_records = []
        for source in sources:
            if source.declared_kind is not InputKind.REQUEST_JSONL:
                continue
            adapted = adapt_jsonl_source(source, config=config)
            if adapted.status is SectionStatus.ERROR:
                continue
            for record in adapted.records:
                fields = record.public_fields
                scope = source_scopes.get(source.source_id, "shared")
                request = record.resolved_fields.get("request")
                key = (scope, request) if is_request_identifier(request) else None
                status = fields.get("status")
                if status == target_status and "event" not in fields and "line" not in fields and key is not None:
                    targets.add(key)
                if "line" in fields:
                    source_records.append((source.source_id, fields["line"], status, key))
        for source_id, line, status, key in source_records:
            if status == target_status or (status is None and key in targets):
                counts[(source_id, line)] += 1
        return counts

    def _http_difference(self, outcome: AuditOutcome, code: str) -> str | None:
        target = self.query.status_filter or 504
        actual = Counter((source, line) for source, line, _ in _http_clues(outcome.parsed_candidate.records, target))
        expected = self._source_http_app_line_counts(
            self._session.sources, self._session.config, target, self._session.source_scopes,
        )
        extra = actual - expected
        if not extra:
            return None
        source, line = next(iter(extra))
        missing = next((value for sid, value in expected - actual if sid == source), None)
        why = f"HTTP {target} 关联错配"
        if missing is not None:
            why += f"到第 {line} 行，来源期望第 {missing} 行"
        return f"来源 {source} · 第 {line} 行不对（{why} · {code}）"

    def _external_difference(self, outcome: AuditOutcome) -> str:
        issues = outcome.report.issues
        if not issues:
            return "外部候选核验未通过 · 请检查候选格式与来源覆盖情况。"

        def priority(issue: IssueRef) -> int:
            if issue.severity == "error":
                return 0
            if issue.severity == "fail":
                return {"privacy": 1, "utility": 2}.get(issue.section, 3)
            if issue.code in HTTP_GAPS or issue.code == "query_evidence_missing":
                return 4
            return 5 if issue.severity == "review" else 6

        issue = min(issues, key=priority)
        location = _issue_location(issue)
        if issue.section == "privacy" and issue.severity == "fail":
            return f"{location + ' · ' if location else ''}隐私残留拦截（{issue.code}）· 候选含有不应公开的内容。"
        if issue.section == "utility" and issue.severity == "fail":
            if outcome.source_gap and outcome.source_gap.code in HTTP_ID_GAPS:
                return at_source(issue, "候选记录与原文不符。") + http_gap_guidance(outcome.source_gap)
            if self.query.kind is not QueryKind.MISSING_MODULE:
                difference = self._http_difference(outcome, issue.code)
                if difference:
                    return difference
            return f"{location + ' · ' if location else ''}关联线索与来源期望不符（{issue.code}）。"
        if issue.section == "coverage" and issue.severity == "error":
            return f"{location + ' · ' if location else ''}候选格式错误（{issue.code}）。"
        if issue.code in HTTP_GAPS:
            return http_gap_guidance(issue)
        if self._session.query.kind is QueryKind.MISSING_MODULE:
            if issue.code == "query_evidence_missing":
                return at_source(issue, MODULE_GAP)
            return f"{location + ' · ' if location else ''}缺包线索核验未通过（{issue.code}）。"
        return f"{location + ' · ' if location else ''}候选需复核（{issue.code}）。"

    def audit_external_candidate(self, candidate: bytes) -> AuditOutcome:
        self._reset_feedback()
        try:
            outcome = self._session.audit_external(candidate)
        except ContractError as error:
            self._refresh(f"外部候选核验失败（{error.code}）· 旧快照已作废")
            raise
        if outcome.approved:
            banner = "外部候选核验通过（退出码 0）"
        else:
            self._difference_override = self._external_difference(outcome)
            banner = f"外部候选核验未通过（退出码 {outcome.exit_code}）· 仅本地显示差异"
        self._refresh(banner)
        return outcome

    def set_envelope_format(self, envelope_format: EnvelopeFormat) -> DesktopViewState:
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
        self._session.set_policy(
            config=replace(self._session.config, request_fields=tuple(request_fields)) if request_fields is not None else None,
            source_scopes=source_scopes,
            allowed_basenames=allowed_basenames,
        )
        return self._invalidate_ui("已确认字段归属/策略 · 旧快照已失效，请重新核验")

    def begin_prepare_task(self) -> tuple[PrepareToken, Callable[[], PrepareOutcome]]:
        """Start a prepare task returning (token, worker_fn) for thread or deterministic testing."""
        token = self._session.begin_prepare()
        self._invalidate_ui("正在后台独立核验…")

        def worker() -> PrepareOutcome:
            try:
                return PrepareSession.run_for_token(token)
            except Exception:
                # The UI must not print input-bearing exceptions from either worker path.
                return PrepareSession.failed_prepare(token, "internal_error")

        return token, worker

    def apply_prepare_result(self, token: PrepareToken, outcome: PrepareOutcome) -> bool:
        """Main-thread completion handler gated strictly by liveness and revision match."""
        if self._closed or not self._session.commit_prepare(token, outcome):
            return False
        if outcome.approved and outcome.snapshot is not None:
            banner = "核验通过（退出码 0）· 已锁定不可变快照，可复制或另存"
        elif outcome.exit_code == int(ExitCode.FAIL):
            banner = "核验拦截（退出码 1）· 发现隐私残留或语义错配，禁止导出"
        elif outcome.exit_code == int(ExitCode.ERROR):
            banner = "输入或格式错误（退出码 2）· 请修正输入后重试"
        else:
            banner = "待人工复核（退出码 3）· 存在未覆盖段或证据不足，请按提示处理"
        self._refresh(banner)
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

    def _finish_export(self, result: ExportResult, dest: Path | None = None) -> ExportResult:
        self._last_export_result = result
        self._last_failed_dest = dest if result.can_retry else None
        self._refresh(result.message)
        return result

    def _export_snapshot(self) -> VerifiedSnapshot | None:
        snapshot = self.active_snapshot
        if self._closed or snapshot is not self._displayed_snapshot or not self._session.is_snapshot_valid(snapshot):
            return None
        return snapshot

    def copy_verified_snapshot_detailed(self, *, confirmed: bool = True) -> ExportResult:
        if not confirmed:
            return ExportResult(False, "copy", "confirmation_required", "未确认复制，剪贴板未更改。", False)
        snapshot = self._export_snapshot()
        if snapshot is None:
            return self._finish_export(ExportResult(False, "copy", "snapshot_unavailable", "当前无有效的已验快照，禁止复制。", False))
        try:
            self._clipboard.write_text(snapshot.to_text())
        except Exception:
            # Clipboard adapters have no common exception type. Their messages can include raw text.
            return self._finish_export(ExportResult(
                False, "copy", "clipboard_write_error", "剪贴板写入失败（clipboard_write_error），可重试或另存文件。", True,
            ))
        return self._finish_export(ExportResult(
            True, "copy", "copied", f"已复制已验快照（{snapshot.byte_length} 字节）。{CLIPBOARD_HISTORY_WARNING}",
            False, snapshot.byte_length,
        ))

    def copy_verified_snapshot(self, *, confirmed: bool = True) -> bool:
        return self.copy_verified_snapshot_detailed(confirmed=confirmed).ok

    def save_verified_snapshot(
        self,
        dest_path: Path | str,
        *,
        confirmed: bool = True,
        opener=None,
    ) -> ExportResult:
        if not confirmed:
            return ExportResult(False, "save", "confirmation_required", "未确认另存，文件系统未更改。", False)
        snapshot = self._export_snapshot()
        if snapshot is None:
            return self._finish_export(ExportResult(False, "save", "snapshot_unavailable", "当前无有效的已验快照，禁止另存。", False))
        target = Path(dest_path)
        try:
            ensure_output_not_input(target, (entry.path for entry in self._source_entries()))
            write_exclusive_bytes(target, snapshot.payload_bytes, opener=opener)
        except ContractError as exc:
            return self._finish_export(ExportResult(
                False, "save", exc.code, f"另存失败（{exc.code}），原文件未被覆盖，请更换新路径后重试。", True,
            ), target)
        return self._finish_export(ExportResult(
            True, "save", "saved", f"已独占另存已验快照（{snapshot.byte_length} 字节，按原字节写入）。",
            False, snapshot.byte_length,
        ))

    def retry_last_export(
        self,
        *,
        dest_path: Path | str | None = None,
        opener=None,
    ) -> ExportResult:
        last = self._last_export_result
        if last is None or not last.can_retry or self._displayed_snapshot is not self.active_snapshot:
            return ExportResult(False, "copy", "no_retry_pending", "当前没有可重试的失败操作。", False)
        if last.action == "copy":
            return self.copy_verified_snapshot_detailed()
        chosen = dest_path if dest_path is not None else self._last_failed_dest
        if chosen is None:
            return ExportResult(False, "save", "no_retry_target", "无待重试的保存目标。", False)
        return self.save_verified_snapshot(chosen, opener=opener)

    def brief_preview(self) -> BriefPreview:
        from .brief_desktop import BriefPreview

        return BriefPreview(self._session, [entry.path for entry in self._source_entries()], self._clipboard)

    def clear(self) -> DesktopViewState:
        self._session.clear()
        return self._state

    def close(self) -> None:
        self._closed = True
        self._session.clear()
        self._refresh("窗口已关闭")


class _TkDispatcher:
    """Worker threads only enqueue callbacks. All Tk calls stay on the UI thread."""

    def __init__(self, root: tk.Tk) -> None:
        self._root = root
        self._callbacks: SimpleQueue[Callable[[], None]] = SimpleQueue()
        self._timer = root.after(25, self._drain)
        root.bind("<Destroy>", self._stop, add="+")

    def dispatch(self, callback: Callable[[], None]) -> None:
        self._callbacks.put(callback)

    def _drain(self) -> None:
        self._timer = self._root.after(25, self._drain)
        while True:
            try:
                callback = self._callbacks.get_nowait()
            except Empty:
                return
            callback()

    def _stop(self, event: tk.Event) -> None:
        if event.widget is self._root:
            self._root.after_cancel(self._timer)


class _PasteWindow:
    """Collect one deliberate paste. No source edits or clipboard reads when opening."""

    def __init__(self, root: tk.Tk, controller: DesktopAppController) -> None:
        import tkinter as tk
        from tkinter import ttk

        self._session = session = controller.session
        self._revision = session.input_revision, session.policy_revision
        self._controller = controller
        self._closed = False
        window = self.window = tk.Toplevel(root)
        window.title('TraceVeil · 新增粘贴来源')
        fit_window(window, (650, 410), (490, 320))
        window.transient(root)
        window.protocol('WM_DELETE_WINDOW', self.close)
        window.bind('<Escape>', lambda _: self.close())
        top = ttk.Frame(window, padding=(14, 12, 14, 6))
        top.pack(fill='x')
        number = 1 if session.synthetic_demo else len(session.sources) + 1
        ttk.Label(top, text=f'新增来源 S{number}', font=('Microsoft YaHei UI', 12, 'bold')).pack(side='left')
        self.kind = tk.StringVar(window, value='自动识别')
        self.selector = ttk.Combobox(top, textvariable=self.kind, width=20, state='readonly',
            values=('自动识别', *(k.value for k in InputKind if k is not InputKind.UNKNOWN)))
        self.selector.pack(side='right')
        warning = ('添加后将替换合成示例。' if session.synthetic_demo else '添加后现有核验结论将失效。')
        ttk.Label(window, text='请手动粘贴一份日志或堆栈。' + warning + '原文仅在本机显示。',
                  padding=(14, 3), justify='left', wraplength=440).pack(fill='x')
        actions = ttk.Frame(window, padding=(14, 8, 14, 12))
        actions.pack(side='bottom', fill='x')
        self.confirm = ttk.Button(actions, text='添加来源', command=self.submit)
        self.confirm.pack(side='right')
        ttk.Button(actions, text='取消', command=self.close).pack(side='right', padx=6)
        self.problem = tk.StringVar(window)
        ttk.Label(window, textvariable=self.problem, foreground='#9d3024', padding=(14, 0),
                  wraplength=430, justify='left').pack(side='bottom', fill='x')
        area = ttk.Frame(window, padding=(14, 6))
        area.pack(fill='both', expand=True)
        self.text = _TkView._text_area(area, editable=True)
        self.text.focus_set()
        window.grab_set()

    @property
    def current(self) -> bool:
        return not self._closed and self._revision == (self._session.input_revision, self._session.policy_revision)

    def submit(self) -> None:
        if not self.current:
            self.close()
            return
        if self.text.compare('end-1c', '>', f'1.0+{MAX_TOTAL_INPUT_BYTES}c'):
            self.problem.set('超过输入上限。请缩小日志范围。')
            return
        content = self.text.get('1.0', 'end-1c')
        if not content.strip():
            self.problem.set('请先粘贴内容。')
            return
        session = self._session
        prior = () if session.synthetic_demo else session.sources
        question = '' if session.synthetic_demo or session.question_error else session.question
        # Validate the entire batch before committing. A malformed new paste must
        # not clear sources the user has already explicitly selected.
        try:
            source, = read_sources([paste_input(content)])
            kind = (_guess_kind_for_path(Path('input.txt'), content) if self.kind.get() == '自动识别'
                    else InputKind(self.kind.get()))
            source = replace(source, source_id=len(prior) + 1, declared_kind=kind, label=f'source-{len(prior) + 1}')
            validate_source_batch((*prior, source), question=question)
        except (ContractError, ValueError):
            self.problem.set('无法添加。请检查输入类型、编码及长度，单行限 1 MiB，合计限 2 MiB。')
            return
        self.close()
        self._controller.set_raw_view_visible(False)
        self._controller.add_pasted_source(content, declared_kind=kind)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self.window.winfo_exists():
            self.window.destroy()


class _TkView:
    def __init__(self, root: tk.Tk, save_picker: Callable[[], Path | str | None] | None) -> None:
        import tkinter as tk
        from tkinter import ttk

        self.root = root
        self._save_picker = save_picker
        self._updating = False
        self._brief: BriefWindow | None = None
        self.controller: DesktopAppController
        self.banner_var = tk.StringVar(value="")
        self.privacy_var = tk.StringVar(value="")
        self.utility_var = tk.StringVar(value="")
        self.coverage_var = tk.StringVar(value="")
        self.clipboard_notice_var = tk.StringVar(value=CLIPBOARD_HISTORY_WARNING)
        self.question_var = tk.StringVar(value="")
        self.kind_var = tk.StringVar(value=InputKind.UNKNOWN.value)

        self._details = None
        self._draft: _PasteWindow | None = None
        self._toolbar()
        self._banner = ttk.Label(root, textvariable=self.banner_var, foreground='#145449', justify='left',
                                 padding=(14, 5), wraplength=850)
        self._banner.pack(fill='x')
        self._editors()
        self._footer()

    def _toolbar(self) -> None:
        import tkinter as tk
        from tkinter import ttk

        # Keep the two primary actions visible, even on a short projector display.
        head = tk.Frame(self.root, background='#113c3b', padx=14, pady=9)
        head.pack(fill='x')
        tk.Label(head, text='TraceVeil', font=('Segoe UI', 16, 'bold'), fg='#f1fffa', bg='#113c3b').pack(side='left')
        tk.Label(head, text='本机核验   /   离线处理', font=('Microsoft YaHei UI', 9),
                 fg='#aee4cc', bg='#113c3b').pack(side='left', padx=16)
        self.brief_btn = ttk.Button(head, text='AI / Issue 摘要', command=self._open_brief, padding=(13, 4))
        self.brief_btn.pack(side='right')
        self.demo_btn = ttk.Button(head, text='加载 504 合成示例', command=lambda: self.controller.load_demo(),
                                   padding=(10, 4))
        self.demo_btn.pack(side='right', padx=9)
        self._inputs = ttk.Frame(self.root, padding=(10, 9, 10, 0))
        self._inputs.pack(fill='x')
        row = self._inputs
        ttk.Label(row, text='输入类型').pack(side='left', padx=(4, 3))
        self.kind_combo = ttk.Combobox(row, textvariable=self.kind_var, values=tuple(kind.value for kind in InputKind),
                                       state='readonly', width=18)
        self.kind_combo.pack(side='left', padx=4)
        self._action(row, '选择文件', self._pick_files)
        self.encoding_btn = ttk.Menubutton(row, text='按编码打开', width=-6)
        self.encoding_menu = tk.Menu(self.encoding_btn, tearoff=False)
        for encoding in SOURCE_ENCODINGS[1:]:
            label = {'utf-8-sig': 'UTF-8 带 BOM', 'utf-16': 'UTF-16 带 BOM'}.get(encoding, encoding.upper())
            self.encoding_menu.add_command(label=label, command=lambda enc=encoding: self._pick_files(enc))
        self.encoding_btn.configure(menu=self.encoding_menu)
        self.encoding_btn.pack(side='left', padx=3)
        self.paste_btn = self._action(row, '新增粘贴来源', self._paste)
        self._action(row, '移除当前来源', self._remove)
        self._action(row, '清空', lambda: self.controller.clear(), side='right')
        self._action(row, '重新核验', lambda: self.controller.run_prepare_async(), side='right')

    @staticmethod
    def _action(row, label, command, *, side='left'):
        from tkinter import ttk

        widget = ttk.Button(row, text=label, command=command, width=-6, padding=(7, 3))
        widget.pack(side=side, padx=3)
        return widget

    def _footer(self) -> None:
        import tkinter as tk
        from tkinter import ttk

        # Pack before the expanding editors so the verdicts cannot fall off the bottom.
        self.bottom = bottom = ttk.Frame(self.root, padding=(13, 3, 13, 7))
        bottom.pack(side='bottom', fill='x', before=self.panes)
        self.check_bar = checks = ttk.Frame(bottom)
        checks.pack(fill='x', pady=(0, 4))
        self.check_labels = []
        for variable in (self.privacy_var, self.utility_var, self.coverage_var):
            label = tk.Label(checks, textvariable=variable, anchor='w', padx=10, pady=5, width=1,
                             font=('Microsoft YaHei UI', 9, 'bold'))
            label.pack(side='left', expand=True, fill='x', padx=(0, 5))
            self.check_labels.append(label)
        self.details_btn = self._action(checks, '核验详情…', self._show_details, side='right')
        self._review = ttk.Frame(bottom)
        self.review_list = tk.Listbox(self._review, height=2, exportselection=False, relief='flat',
                                      background='#fff5e9', foreground='#7d391a', borderwidth=0)
        scroll = ttk.Scrollbar(self._review, command=self.review_list.yview)
        scroll.pack(side='right', fill='y')
        self.review_list.configure(yscrollcommand=scroll.set)
        self.review_list.pack(fill='x', expand=True)
        self._notice = ttk.Label(bottom, textvariable=self.clipboard_notice_var, wraplength=840,
                                 justify='left', foreground='#445f5c')
        self._notice.pack(fill='x')
        bottom.bind('<Configure>', self._fit_footer)

    def _fit_footer(self, event) -> None:
        width = max(220, event.width - 38)
        self._notice.configure(wraplength=width)
        self._banner.configure(wraplength=width)

    def _show_details(self) -> None:
        import tkinter as tk
        from tkinter import ttk

        if self._details is not None and self._details.winfo_exists():
            self._details.lift()
            return
        state = self.controller.state
        details = self._details = tk.Toplevel(self.root)
        details.title('TraceVeil · 本机核验详情')
        fit_window(details, (680, 460), (410, 300))
        details.transient(self.root)
        details.bind('<Escape>', lambda _: details.destroy())
        ttk.Label(details, text='本机核验详情', padding=(14, 9), font=('Microsoft YaHei UI', 13, 'bold')).pack(anchor='w')
        ttk.Button(details, text='关闭', command=details.destroy).pack(side='bottom', pady=10)
        area = ttk.Frame(details, padding=(14, 0))
        area.pack(fill='both', expand=True)
        scroll = ttk.Scrollbar(area)
        scroll.pack(side='right', fill='y')
        text = tk.Text(area, wrap='char', background='#f2f6f7', foreground='#142f38', relief='flat',
                       font=('Microsoft YaHei UI', 10), padx=12, pady=10, exportselection=False,
                       yscrollcommand=scroll.set)
        text.pack(fill='both', expand=True)
        scroll.configure(command=text.yview)
        text.tag_configure('heading', foreground='#086453', font=('Microsoft YaHei UI', 10, 'bold'), spacing1=8)
        for title, value in (('核验条件', state.query_summary), ('隐私', state.privacy_summary),
                             ('线索', state.utility_summary), ('覆盖', state.coverage_summary),
                             ('保留线索', '\n'.join(state.retained_clues) or '无'), ('首次差异', state.first_difference),
                             ('下一步', state.next_step_guidance or '分享前请人工复核。')):
            text.insert('end', title + '\n', 'heading')
            text.insert('end', value + '\n')
        text.configure(state='disabled')

    def _open_brief(self) -> None:
        from .brief_desktop import BriefWindow

        if self._brief and self._brief.preview.current:
            self._brief.window.lift()
            return
        self._brief = BriefWindow(self.root, self.controller.brief_preview(), self.controller._dispatcher, self._save_picker)

    def _editors(self) -> None:
        import tkinter as tk
        from tkinter import ttk

        self.panes = panes = ttk.PanedWindow(self.root, orient='horizontal')
        panes.pack(fill='both', expand=True, padx=9, pady=(0, 4))
        left = ttk.Frame(panes, padding=4)
        title = ttk.Frame(left)
        title.pack(fill='x', pady=(0, 5))
        self.source_title = tk.StringVar(self.root)
        ttk.Label(title, textvariable=self.source_title, font=('Microsoft YaHei UI', 10, 'bold')).pack(side='left')
        self.show_raw_btn = self._action(title, '按需查看/隐藏原文',
            lambda: self.controller.set_raw_view_visible(not self.controller.state.raw_view_visible), side='right')
        self.source_list = tk.Listbox(left, height=3, width=12, exportselection=False, relief='flat',
                                      bg='#e4efec', fg='#1c3e3c', selectbackground='#166759', selectforeground='white')
        self.source_list.pack(fill='x', pady=(0, 5))
        self.input_hint = tk.StringVar(self.root)
        ttk.Label(left, textvariable=self.input_hint, foreground='#3a5b55', width=1).pack(fill='x', pady=(0, 4))
        manual = ttk.Frame(left)
        manual.pack(fill='x', side='bottom', pady=(6, 0))
        self.remove_btn = self._action(manual, '手动删除选中段', self._apply_issue)
        self.mask_btn = self._action(manual, '附加遮盖选中段', self._mask)
        self.source_text = self._text_area(left, editable=True)
        panes.add(left, weight=4)

        right = ttk.Frame(panes, padding=4)
        heading = ttk.Frame(right)
        heading.pack(fill='x', pady=(0, 4))
        ttk.Label(heading, text='我要排查什么', font=('Microsoft YaHei UI', 10, 'bold')).pack(side='left')
        self.query_summary_var = tk.StringVar(value='当前条件：默认 504 最小化')
        ttk.Label(heading, textvariable=self.query_summary_var, foreground='#065f50').pack(side='right')
        question = ttk.Frame(right)
        question.pack(fill='x', pady=(0, 5))
        ttk.Label(question, text='完整文件标题').pack(side='left', padx=(0, 6))
        ttk.Entry(question, textvariable=self.question_var).pack(fill='x', expand=True)
        self.query_mode_var = tk.StringVar(value='default')
        self.status_var = tk.StringVar(value='504')
        self.modules_var = tk.StringVar(value='')
        query_frame = ttk.Frame(right)
        query_frame.pack(fill='x', pady=(0, 5))
        self.query_combo = ttk.Combobox(query_frame, textvariable=self.query_mode_var,
                                        values=('默认（504 最小化）', 'HTTP 状态排查', 'Python 缺包排查'),
                                        state='readonly', width=16)
        self.query_combo.pack(side='left')
        ttk.Label(query_frame, text='状态码').pack(side='left', padx=(6, 1))
        self.status_entry = ttk.Entry(query_frame, textvariable=self.status_var, width=5)
        self.status_entry.pack(side='left', padx=2)
        ttk.Label(query_frame, text='允许模块').pack(side='left', padx=(6, 1))
        self.modules_entry = ttk.Entry(query_frame, textvariable=self.modules_var, width=8)
        self.modules_entry.pack(side='left', padx=2, fill='x', expand=True)
        self.clue_var = tk.StringVar(value='')
        self.clue_label = ttk.Label(right, textvariable=self.clue_var, foreground='#285d55', padding=(0, 2), width=1)
        self.clue_label.pack(fill='x', pady=(0, 4))
        self.clue_label.bind('<Configure>', lambda event: self.clue_label.configure(wraplength=max(160, event.width - 6)))
        export = ttk.Frame(right)
        export.pack(side='bottom', fill='x', pady=(6, 0))
        self.copy_btn = self._action(export, '复制已验快照', lambda: self.controller.copy_verified_snapshot())
        self.save_btn = self._action(export, '另存已验文件', self._save_verified)
        self.retry_btn = self._action(export, '重试上次导出', lambda: self.controller.retry_last_export())
        self.preview_text = self._text_area(right, editable=False)
        panes.add(right, weight=5)

    @staticmethod
    def _text_area(parent, *, editable):
        import tkinter as tk
        from tkinter import ttk

        frame = ttk.Frame(parent)
        frame.pack(fill='both', expand=True)
        scroll = ttk.Scrollbar(frame)
        scroll.pack(side='right', fill='y')
        text = tk.Text(frame, wrap='char', height=6, width=20, state='normal' if editable else 'disabled',
                       relief='flat', padx=10, pady=9, spacing3=2, background='white' if editable else '#f1f7f5',
                       foreground='#173833', yscrollcommand=scroll.set, exportselection=False)
        text.pack(fill='both', expand=True)
        scroll.configure(command=text.yview)
        return text

    def _show_status(self, state: DesktopViewState) -> None:
        if self._details is not None:
            if self._details.winfo_exists():
                self._details.destroy()
            self._details = None
        colors = {
            SectionStatus.PASS: ('通过', '#dbf2e7', '#0d5e4d'), SectionStatus.FAIL: ('拦截', '#ffe4de', '#9d3024'),
            SectionStatus.REVIEW: ('需复核', '#ffefcf', '#805011'), SectionStatus.ERROR: ('出错', '#ffe4de', '#9d3024'),
            SectionStatus.NA: ('未核验', '#e4eceb', '#465f5d'),
        }
        for label, (name, status, var) in zip(self.check_labels, (
            ('隐私', state.privacy_status, self.privacy_var), ('线索', state.utility_status, self.utility_var),
            ('覆盖', state.coverage_status, self.coverage_var),
        ), strict=True):
            verdict, background, text = colors[status]
            var.set(f'{name}   ·   {verdict}')
            label.configure(bg=background, fg=text)
        if state.actionable_issues:
            self._review.pack(fill='x', before=self._notice, pady=(0, 4))
        else:
            self._review.pack_forget()
        self.source_title.set(f'本机来源  ·  {len(state.source_labels)} 份' if state.source_labels else '本机来源')
        self.input_hint.set('在下方粘贴日志，或选择文件载入。' if not state.source_labels else
                            '原文仅在本机显示，编辑后需重新核验。' if state.raw_view_visible else
                            '原文已隐藏。切换来源后请重新核验。')
        if state.retained_clues:
            count = len(state.retained_clues)
            lead = (f'保留 {count} 条  ·  ' if count > 1 else '保留线索  ·  ')
            self.clue_var.set(lead + state.retained_clues[0][:100])
        elif state.first_difference != '无':
            self.clue_var.set('首次差异  ·  ' + state.first_difference[:100])
        else:
            self.clue_var.set(state.next_step_guidance or '完整文件预览  ·  核验通过后显示。')

    def bind(self, controller: DesktopAppController) -> None:
        self.controller = controller
        for variable, update in (
            (self.question_var, controller.edit_question),
            (self.status_var, controller.set_http_status),
            (self.modules_var, controller.set_allowed_modules),
        ):
            variable.trace_add("write", lambda *_, var=variable, apply=update: self._write(var, apply))
        self.kind_combo.bind("<<ComboboxSelected>>", lambda _: controller.set_input_kind(self.kind_var.get()))
        self.query_combo.bind("<<ComboboxSelected>>", lambda _: controller.set_query_mode(self.query_mode_var.get()))
        self.source_text.bind("<<Modified>>", self._source_modified)
        self.source_list.bind("<<ListboxSelect>>", self._source_selected)
        self.root.protocol("WM_DELETE_WINDOW", self._close)

    def _write(self, var: tk.StringVar, apply: Callable[[str], object]) -> None:
        if not self._updating:
            apply(var.get())

    def _pick_files(self, encoding: str = 'utf-8') -> None:
        selected = InputKind(self.kind_var.get())
        self.controller.select_explicit_files(declared_kinds=None if selected is InputKind.UNKNOWN else [selected],
                                              encoding=encoding)

    def _paste(self) -> None:
        if self._draft is not None and self._draft.window.winfo_exists():
            self._draft.window.lift()
            return
        self._draft = _PasteWindow(self.root, self.controller)

    def _add_text(self, text: str) -> None:
        kind = InputKind(self.kind_var.get())
        if kind is InputKind.UNKNOWN:
            kind = _guess_kind_for_path(Path("input.txt"), text)
        self.controller.add_pasted_source(text, declared_kind=kind)

    def _remove(self) -> None:
        if self.controller.state.source_labels:
            self.controller.remove_source(self.controller.state.active_source_index)

    def _source_modified(self, event: tk.Event) -> None:
        if self._updating or not self.source_text.edit_modified():
            return
        self.source_text.edit_modified(False)
        if str(self.source_text.cget("state")) != "normal":
            return
        text = self.source_text.get("1.0", "end-1c")
        state = self.controller.state
        if state.source_labels:
            self.controller.edit_source(state.active_source_index, text)
        else:
            self.controller.set_raw_view_visible(True)
            self._add_text(text)

    def _source_selected(self, event: tk.Event) -> None:
        selected = self.source_list.curselection()
        if selected and not self._updating:
            self.controller.select_source(int(selected[0]))

    def _apply_issue(self, *, mask: bool = False) -> bool:
        selected = self.review_list.curselection()
        if not selected:
            return False
        issue = self.controller.state.actionable_issues[selected[0]]
        if not mask and not issue.can_manual_remove:
            return False
        if None in (issue.source, issue.record, issue.line, issue.span_start, issue.span_end):
            return False
        self.controller.add_manual_removal(
            source=issue.source, record=issue.record, line=issue.line,
            start=issue.span_start, end=issue.span_end,
        )
        return True

    def _mask(self) -> None:
        if self._apply_issue(mask=True):
            return
        if str(self.source_text.cget("state")) != "normal":
            return
        ranges = self.source_text.tag_ranges("sel")
        if len(ranges) != 2:
            return
        start_index, end_index = str(ranges[0]), str(ranges[1])
        start_line, start_col = (int(part) for part in start_index.split("."))
        end_line, end_col = (int(part) for part in end_index.split("."))
        if start_line != end_line or end_col <= start_col:
            return
        raw_lines = physical_lines(self.controller.state.active_raw_text, keepends=True)
        line_index = start_line - 1
        if line_index < 0 or line_index >= len(raw_lines):
            return
        line_content = raw_lines[line_index].rstrip("\r\n")
        if end_col > len(line_content):
            return
        line_offset = sum(len(line) for line in raw_lines[:line_index])
        self.controller.add_manual_removal(
            source=self.controller.state.active_source_index + 1,
            record=start_line,
            line=start_line,
            start=line_offset + start_col,
            end=line_offset + end_col,
        )

    def _save_verified(self) -> None:
        from tkinter import filedialog

        if not self.controller.state.can_save:
            return
        chosen = self._save_picker() if self._save_picker is not None else filedialog.asksaveasfilename(
            parent=self.root,
            title="另存已验文件",
            defaultextension=".md",
            filetypes=(("TraceVeil share", "*.md"), ("JSON Lines", "*.jsonl")),
        )
        if chosen:
            self.controller.save_verified_snapshot(chosen, confirmed=True)

    def _close(self) -> None:
        self.controller.close()
        self.root.destroy()

    def render(self, state: DesktopViewState) -> None:
        self._updating = True
        try:
            self._render(state)
        finally:
            self._updating = False

    def _render(self, state: DesktopViewState) -> None:
        if self._draft and not self._draft.current:
            self._draft.close()
            self._draft = None
        self.paste_btn.configure(state='disabled' if state.busy or len(state.source_labels) >= MAX_SOURCES else 'normal')
        if self._brief and not self._brief.preview.current:
            self._brief.close()
            self._brief = None
        self.brief_btn.configure(state="normal" if state.source_labels and not state.busy else "disabled")
        self.banner_var.set(state.status_banner)
        self._show_status(state)
        self.clipboard_notice_var.set(state.clipboard_history_notice)
        self.query_mode_var.set({
            "default": "默认（504 最小化）",
            "http_status": "HTTP 状态排查",
            "missing_module": "Python 缺包排查",
        }.get(state.query_mode, state.query_mode))
        self.query_summary_var.set(f"当前条件：{state.query_summary}")
        if self.status_var.get() != state.status_input_text:
            self.status_var.set(state.status_input_text)
        if self.modules_var.get() != state.modules_input_text:
            self.modules_var.set(state.modules_input_text)
        if self.question_var.get() != state.question_text:
            self.question_var.set(state.question_text)
        if self.source_text.get("1.0", "end-1c") != state.active_raw_text:
            self.source_text.configure(state="normal")
            self.source_text.delete("1.0", "end")
            self.source_text.insert("1.0", state.active_raw_text)
        self.source_text.edit_modified(False)
        self.source_text.configure(
            state=("normal" if not state.source_labels or state.raw_view_visible else "disabled")
        )
        self.source_list.delete(0, "end")
        for i, label in enumerate(state.source_labels, 1):
            self.source_list.insert("end", f'S{i}    {label}')
        if state.source_labels:
            self.source_list.selection_clear(0, "end")
            self.source_list.selection_set(state.active_source_index)
            self.source_list.activate(state.active_source_index)
            self.source_list.see(state.active_source_index)
        if state.source_kinds:
            self.kind_var.set(state.source_kinds[state.active_source_index].value)
        else:
            self.kind_var.set(state.input_kind.value)
        selection = self.review_list.curselection()
        self.review_list.delete(0, "end")
        for issue in state.actionable_issues:
            self.review_list.insert("end", f"{issue.code} · {issue.guidance}")
        if state.actionable_issues:
            index = min(selection[0] if selection else 0, len(state.actionable_issues) - 1)
            self.review_list.selection_set(index)
            self.review_list.activate(index)
        if self.preview_text.get("1.0", "end-1c") != state.preview_text:
            self.preview_text.configure(state="normal")
            self.preview_text.delete("1.0", "end")
            self.preview_text.insert("1.0", state.preview_text)
        self.preview_text.configure(state="disabled")
        self.copy_btn.configure(state="normal" if state.can_copy else "disabled")
        self.save_btn.configure(state="normal" if state.can_save else "disabled")
        retry_enabled = bool(
            state.can_save
            and state.last_export_result is not None
            and state.last_export_result.can_retry
        )
        self.retry_btn.configure(state="normal" if retry_enabled else "disabled")


def create_tk_desktop_app(
    *,
    clipboard: ClipboardAdapter | None = None,
    file_picker: FilePickerAdapter | None = None,
    save_picker: Callable[[], Path | str | None] | None = None,
    withdraw: bool = False,
) -> tuple[object, DesktopAppController]:
    """Create thin Tk desktop window wired to DesktopAppController (lazy tkinter import)."""
    import tkinter as tk
    from tkinter import filedialog

    from .desktop_proto import TkClipboardAdapter

    root = tk.Tk()
    if withdraw:
        root.withdraw()
    root.title("TraceVeil V2 · 独立核验工作台")
    fit_window(root, (1040, 680), (830, 520))

    active_clipboard: ClipboardAdapter = (
        clipboard if clipboard is not None else TkClipboardAdapter(root)
    )

    class _TkFilePicker:
        def pick_files(self) -> Sequence[Path]:
            chosen = filedialog.askopenfilenames(parent=root, title="选择 TraceVeil 来源文件")
            return tuple(Path(item) for item in chosen)

    view = _TkView(root, save_picker)
    controller = DesktopAppController(
        active_clipboard,
        file_picker=file_picker if file_picker is not None else _TkFilePicker(),
        view=view,
        dispatcher=_TkDispatcher(root),
    )
    view.bind(controller)
    root.update_idletasks()
    return root, controller
