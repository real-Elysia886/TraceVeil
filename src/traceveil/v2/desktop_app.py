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

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
import json
import re
import threading
from typing import Collection, Mapping, Protocol, Sequence

from .adapter_jsonl import DEFAULT_REQUEST_CONFIG, RequestJSONLConfig, adapt_jsonl_source
from .contracts import (
    AuditReport,
    ContractError,
    CoverageMetrics,
    EnvelopeFormat,
    ExitCode,
    FindingCategory,
    InputKind,
    IssueRef,
    Location,
    MAX_SOURCES,
    MAX_TOTAL_INPUT_BYTES,
    PolicyAction,
    REPORT_FORMAT_V2,
    SectionStatus,
    Source,
    TextSpan,
    RecordKind,
    SectionResult,
    parse_candidate_bytes,
)
from .demo_sample import BUNDLED_CASE504_DIR, DEMO_QUESTION
from .desktop_proto import ClipboardAdapter, FilePickerAdapter
from .ingest import file_input, paste_input, read_sources
from .policy import HIGH_RISK_CATEGORIES, ManualAnnotation
from .safe_io import ensure_output_not_input, write_exclusive_bytes
from .service import PrepareOutcome, PrepareSession, PrepareToken, VerifiedSnapshot
from .contracts import LocalDiagnosticQuery, QueryKind
from .candidate_parser import parse_external_candidate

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
    input_kind: InputKind = InputKind.UNKNOWN
    query_mode: str = "default"
    query_summary: str = "默认核验"
    retained_clues: tuple[str, ...] = ()
    first_difference: str = "无"
    next_step_guidance: str = ""
    query_error: str | None = None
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
    non_empty = [line for line in text.splitlines() if line.strip()]
    if non_empty:
        try:
            decoded = [json.loads(line) for line in non_empty[:3]]
        except (TypeError, ValueError):
            decoded = []
        if decoded and all(isinstance(row, dict) for row in decoded):
            return InputKind.REQUEST_JSONL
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
        self._default_input_kind: InputKind = InputKind.UNKNOWN
        self._active_source_index: int = 0
        self._raw_view_visible: bool = False
        self._busy: bool = False
        self._closed: bool = False
        self._envelope_format: EnvelopeFormat = EnvelopeFormat.MARKDOWN
        self._last_export_result: ExportResult | None = None
        self._difference_override: str | None = None
        self._last_failed_action: str | None = None
        self._last_failed_dest: Path | None = None
        self._query = LocalDiagnosticQuery()
        self._query_error: str | None = None
        self._status_input_text = "504"
        self._modules_input_text = ""
        self._allowed_basenames: frozenset[str] = frozenset()
        self._config = DEFAULT_REQUEST_CONFIG
        self._source_scopes: dict[int, str] = {}
        self._manual_annotations: tuple[ManualAnnotation, ...] = ()
        self._synthetic_demo = False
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

    @property
    def query(self) -> LocalDiagnosticQuery:
        """Current local-only diagnostic query configuration."""
        return self._query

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

    def _clear_sources_after_ingest_error(
        self,
        code: str,
        *,
        source_index: int | None = None,
    ) -> DesktopViewState:
        """Clear stale input and expose only a fixed, source-indexed error."""
        self._entries.clear()
        self._source_file_paths.clear()
        self._synthetic_demo = False
        self._active_source_index = 0
        self._raw_view_visible = False
        self._session.set_sources((), synthetic_demo=False)
        where = f"来源 {source_index}" if source_index is not None else "来源集合"
        return self._invalidate_ui(
            f"{where} 输入内容无效或超过限制（{code}）· 旧快照已作废，请修正后重试"
        )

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
            issues = tuple(
                _build_actionable_issue(issue)
                for issue in report.issues
                if issue.severity != "info"
            )
            exit_code = int(report.exit_code)

        approved = (
            not self._closed
            and not self._busy
            and self._query_error is None
            and snapshot is not None
            and self._session.is_snapshot_valid(snapshot)
        )
        preview = snapshot.to_text() if approved and snapshot is not None else ""

        # Local-only clue projection is derived from the immutable verified
        # payload.  It is deliberately kept out of ``preview`` and export
        # bytes.  Mapping traceback exceptions to their frame line gives the
        # user a useful physical source coordinate without exposing raw input.
        retained: list[str] = []
        if approved and snapshot is not None:
            try:
                parsed = parse_candidate_bytes(snapshot.payload_bytes)
                frame_lines: dict[tuple[int, int], int] = {}
                for rec in parsed.records:
                    if rec.kind is RecordKind.TRACEBACK_FRAME:
                        chain = rec.fields.get("chain_index")
                        line = rec.fields.get("line")
                        if type(chain) is int and type(line) is int:
                            frame_lines[(rec.source, chain)] = line
                if self._query.kind is QueryKind.MISSING_MODULE:
                    for rec in parsed.records:
                        if rec.kind is not RecordKind.TRACEBACK_EXCEPTION:
                            continue
                        module = rec.fields.get("missing_module")
                        chain = rec.fields.get("chain_index")
                        if type(module) is str and type(chain) is int:
                            line = frame_lines.get((rec.source, chain))
                            where = f"来源 {rec.source}"
                            if line is not None:
                                where += f" · 第 {line} 行"
                            retained.append(f"{where} · 缺包 {module}")
                else:
                    target = (
                        self._query.status_filter
                        if self._query.kind is QueryKind.HTTP_STATUS
                        else 504
                    )
                    target_requests = {
                        rec.fields.get("request")
                        for rec in parsed.records
                        if rec.kind is RecordKind.REQUEST_GATEWAY
                        and rec.fields.get("status") == target
                        and rec.fields.get("request") is not None
                    }
                    for rec in parsed.records:
                        fields = rec.fields
                        if rec.kind is RecordKind.REQUEST_RECORD:
                            line = fields.get("line")
                            if fields.get("status") == target and type(line) is int:
                                label = fields.get("event") or fields.get("error") or "HTTP 关联事件"
                                retained.append(
                                    f"来源 {rec.source} · 第 {line} 行 · {label} (HTTP {target})"
                                )
                        elif rec.kind is RecordKind.REQUEST_APP:
                            line = fields.get("line")
                            req = fields.get("request")
                            matched_gateway = req in target_requests
                            matched_direct = fields.get("status") == target
                            status = fields.get("status")
                            if (
                                type(line) is int
                                and (matched_gateway or matched_direct)
                                and (status is None or status == target)
                            ):
                                label = fields.get("event") or fields.get("error") or "HTTP 关联事件"
                                retained.append(
                                    f"来源 {rec.source} · 第 {line} 行 · {label} (HTTP {target})"
                                )
                if not retained:
                    for rec in parsed.records:
                        fields = rec.fields
                        if rec.kind is RecordKind.TERMINAL_LINE:
                            line = fields.get("line")
                            if type(line) is int:
                                detail = fields.get("error") or fields.get("status") or fields.get("text") or "终端线索"
                                retained.append(f"来源 {rec.source} · 第 {line} 行 · {detail}")
                        elif rec.kind is RecordKind.TRACEBACK_EXCEPTION:
                            chain = fields.get("chain_index")
                            if type(chain) is int:
                                line = frame_lines.get((rec.source, chain))
                                where = f"来源 {rec.source}"
                                if line is not None:
                                    where += f" · 第 {line} 行"
                                retained.append(f"{where} · {fields.get('exception_type', '异常线索')}")
            except Exception:
                retained = []
        query_summary = "默认 504 最小化"
        if self._query.kind is QueryKind.HTTP_STATUS:
            query_summary = f"HTTP 状态 {self._query.status_filter}"
        elif self._query.kind is QueryKind.MISSING_MODULE:
            query_summary = f"Python 缺包（已授权 {len(self._query.allowed_modules)} 个模块）"
        first_difference = self._difference_override or "无"
        fail_issue = next((i for i in issues if i.severity == "fail"), None)
        if fail_issue is not None and self._difference_override is None:
            location = []
            if fail_issue.source is not None:
                location.append(f"来源 {fail_issue.source}")
            if fail_issue.line is not None:
                location.append(f"第 {fail_issue.line} 行")
            elif fail_issue.record is not None:
                location.append(f"第 {fail_issue.record} 条")
            first_difference = (
                f"{' · '.join(location) or '候选记录'} · {fail_issue.code} · "
                "候选内容与来源期望不符，请核对该位置。"
            )
        next_step = ""
        if report is not None and report.exit_code == ExitCode.REVIEW:
            if self._query.kind is QueryKind.HTTP_STATUS:
                next_step = "请检查状态码是否与日志匹配，再重新核验。"
            elif self._query.kind is QueryKind.MISSING_MODULE:
                next_step = "请确认模块名已在本地允许清单中授权，或删除未覆盖段后重新核验。"
            else:
                next_step = "请补充或修正本地线索后重新核验，再导出。"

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
            input_kind=self._default_input_kind,
            query_mode=self._query.kind.value,
            query_summary=query_summary,
            retained_clues=tuple(retained),
            first_difference=first_difference,
            next_step_guidance=next_step,
            query_error=self._query_error,
            status_input_text=self._status_input_text,
            modules_input_text=self._modules_input_text,
        )

    def _invalidate_ui(self, banner: str) -> DesktopViewState:
        self._busy = False
        self._last_export_result = None
        self._difference_override = None
        self._last_failed_action = None
        self._last_failed_dest = None
        self._state = self._build_state(banner=banner, report=None, snapshot=None)
        self._emit()
        return self._state

    def load_demo(self, *, run_verify: bool = True) -> DesktopViewState:
        """Load bundled synthetic 504 sources and route through the exact same PrepareSession."""
        # The bundled demo is intentionally the legacy default workflow.
        self._query = LocalDiagnosticQuery()
        self._query_error = None
        self._status_input_text = "504"
        self._modules_input_text = ""
        self._allowed_basenames = frozenset({"client.py"})
        self._config = DEFAULT_REQUEST_CONFIG
        self._source_scopes = {}
        self._manual_annotations = ()
        self._synthetic_demo = True
        self._session.set_query(self._query)
        self._source_file_paths.clear()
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
        if len(picked) > MAX_SOURCES:
            return self._clear_sources_after_ingest_error(
                "source_limit_exceeded", source_index=MAX_SOURCES + 1
            )

        # Revoke any previous snapshot before attempting a new explicit input.
        self._session.set_sources((), synthetic_demo=False)
        paths = [Path(p) for p in picked]
        raw_texts: list[str] = []
        chosen_kinds: list[InputKind] = []
        checked_sources: list[Source] = []
        try:
            question_bytes = len(self._session.question.encode("utf-8"))
        except UnicodeError:
            question_bytes = 0
        remaining_bytes = MAX_TOTAL_INPUT_BYTES - question_bytes
        if remaining_bytes < 0:
            return self._clear_sources_after_ingest_error("input_limit_exceeded")
        for idx, path in enumerate(paths, 1):
            requested_kind = (
                declared_kinds[0]
                if declared_kinds is not None and len(declared_kinds) == 1
                else declared_kinds[idx - 1]
                if declared_kinds is not None and idx - 1 < len(declared_kinds)
                else InputKind.UNKNOWN
            )
            try:
                # The bounded ingest layer performs the only file read.  This
                # preflight gives us a stable source index for decode/limit errors.
                checked = read_sources([file_input(path, declared_kind=InputKind.UNKNOWN)])[0]
            except ContractError as exc:
                return self._clear_sources_after_ingest_error(exc.code, source_index=idx)
            except (OSError, ValueError):
                return self._clear_sources_after_ingest_error("source_read_error", source_index=idx)
            if checked.byte_length > remaining_bytes:
                return self._clear_sources_after_ingest_error("input_limit_exceeded", source_index=idx)
            remaining_bytes -= checked.byte_length
            checked_sources.append(checked)
            raw_text = checked.raw_text
            kind = requested_kind if requested_kind is not InputKind.UNKNOWN else _guess_kind_for_path(path, raw_text)
            raw_texts.append(raw_text)
            chosen_kinds.append(kind)

        # The per-file bounded reads above are the sole disk reads. Re-label and
        # re-number those validated Source objects for the selected source set.
        built = tuple(
            replace(src, source_id=index, label=f"source-{index}", declared_kind=kind)
            for index, (src, kind) in enumerate(zip(checked_sources, chosen_kinds), 1)
        )
        self._entries = [
            SourceEntry(
                label=f"已选来源 {idx}",
                declared_kind=kind,
                raw_text=text,
                source_obj=src,
            )
            for idx, (kind, text, src) in enumerate(zip(chosen_kinds, raw_texts, built), 1)
        ]
        self._source_file_paths = paths
        self._active_source_index = 0
        self._synthetic_demo = False
        self._session.set_sources(built, synthetic_demo=False)
        if chosen_kinds:
            self._default_input_kind = chosen_kinds[0]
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
        """Add an explicitly pasted source and immediately invalidate prior approval."""
        if declared_kind is None:
            declared_kind = self._default_input_kind
        idx = len(self._entries) + 1
        self._session.set_sources((), synthetic_demo=False)
        candidate_entries = [
            *self._entries,
            SourceEntry(
                label=label or f"粘贴来源 {idx}",
                declared_kind=declared_kind,
                raw_text=text,
                source_obj=None,  # type: ignore[arg-type]
            ),
        ]
        try:
            built = read_sources(
                [paste_input(entry.raw_text, declared_kind=entry.declared_kind) for entry in candidate_entries],
                question=self._session.question,
            )
        except ContractError as exc:
            return self._clear_sources_after_ingest_error(exc.code, source_index=exc.source)
        except (OSError, ValueError):
            return self._clear_sources_after_ingest_error("source_read_error")
        self._entries = [
            SourceEntry(entry.label, entry.declared_kind, entry.raw_text, src)
            for entry, src in zip(candidate_entries, built)
        ]
        self._active_source_index = len(self._entries) - 1
        self._synthetic_demo = False
        self._session.set_sources(built, synthetic_demo=False)
        return self._invalidate_ui("已新增来源 · 旧快照已失效，请重新核验")

    def set_input_kind(self, declared_kind: InputKind | str) -> DesktopViewState:
        """Change the declared input kind for all current sources and revoke approval."""
        try:
            kind = declared_kind if isinstance(declared_kind, InputKind) else InputKind(declared_kind)
        except (TypeError, ValueError):
            return self._clear_sources_after_ingest_error("invalid_input_kind")
        self._default_input_kind = kind
        self._synthetic_demo = False
        if not self._entries:
            self._session.set_sources((), synthetic_demo=False)
            return self._invalidate_ui(f"输入类型已切换为 {kind} · 可继续输入来源")
        old_entries = self._entries
        self._entries = [replace(entry, declared_kind=kind) for entry in old_entries]
        self._session.set_sources((), synthetic_demo=False)
        try:
            self._rebuild_sources(synthetic_demo=False)
        except ContractError as exc:
            return self._clear_sources_after_ingest_error(exc.code)
        return self._invalidate_ui(f"输入类型已切换为 {kind} · 旧快照已失效，请重新核验")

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
        self._synthetic_demo = False
        self._synthetic_demo = False
        # Revoke the old snapshot before reparsing user-controlled text. If the
        # edit is malformed or exceeds an input limit, it must not leave the
        # previous successful snapshot exportable.
        self._session.set_sources((), synthetic_demo=False)
        try:
            self._rebuild_sources(synthetic_demo=False)
        except ContractError as exc:
            return self._clear_sources_after_ingest_error(exc.code, source_index=index + 1)
        return self._invalidate_ui("输入内容已修改 · 已立即禁止复制与另存，请重新核验")

    def remove_source(self, index: int) -> DesktopViewState:
        """Delete one source and immediately invalidate prior approval."""
        if index < 0 or index >= len(self._entries):
            raise IndexError("source index out of range")
        del self._entries[index]
        if index < len(self._source_file_paths):
            del self._source_file_paths[index]
        self._active_source_index = max(0, min(self._active_source_index, len(self._entries) - 1))
        self._synthetic_demo = False
        self._rebuild_sources(synthetic_demo=False)
        return self._invalidate_ui("已删除来源 · 旧结论与快照已立即失效")

    def select_source(self, index: int) -> DesktopViewState:
        if not self._entries:
            return self._state
        if index < 0 or index >= len(self._entries):
            raise IndexError("source index out of range")
        self._active_source_index = index
        # Revoke the underlying session snapshot, not only the rendered view.
        self._session.set_sources(self._session.sources, synthetic_demo=False)
        return self._invalidate_ui("已切换来源 · 旧快照已失效，请重新核验")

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
        if kind is QueryKind.DEFAULT:
            query = LocalDiagnosticQuery()
        elif kind is QueryKind.HTTP_STATUS:
            self._query = LocalDiagnosticQuery(kind, status_filter=504)
            try:
                status = self._parse_status(self._status_input_text)
            except ValueError:
                return self._set_query_error("invalid_status_filter", "状态码无效（请输入 100..599），旧快照已作废")
            query = LocalDiagnosticQuery(kind, status_filter=status)
        else:
            self._query = LocalDiagnosticQuery(kind, allowed_modules=frozenset())
            try:
                modules = self._parse_modules(self._modules_input_text)
                query = LocalDiagnosticQuery(kind, allowed_modules=modules)
            except (ValueError, ContractError):
                return self._set_query_error("invalid_allowed_modules", "允许模块名无效，请使用点分 Python 标识符，旧快照已作废")
        self._query = query
        self._query_error = None
        self._session.set_query(query)
        return self._invalidate_ui("本地查询模式已修改 · 旧快照已失效")

    @staticmethod
    def _parse_status(status: int | str) -> int:
        if type(status) is int:
            value = status
        elif type(status) is str and re.fullmatch(r"[0-9]+", status):
            value = int(status)
        else:
            raise ValueError("invalid status")
        if not 100 <= value <= 599:
            raise ValueError("invalid status")
        return value

    @staticmethod
    def _parse_modules(modules: Collection[str] | str) -> frozenset[str]:
        if type(modules) is str:
            names = [part for part in re.split(r"[\s,]+", modules.strip()) if part]
        else:
            names = list(modules)
        return frozenset(names)

    def _set_query_error(self, code: str, message: str) -> DesktopViewState:
        self._query_error = code
        if code == "invalid_status_filter":
            self._query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=504)
        elif code == "invalid_allowed_modules":
            self._query = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset())
        self._session.set_query(self._query)
        return self._invalidate_ui(message)

    def set_http_status(self, status: int | str) -> DesktopViewState:
        self._status_input_text = str(status)
        try:
            parsed = self._parse_status(status)
            query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=parsed)
        except (ValueError, ContractError):
            return self._set_query_error("invalid_status_filter", "状态码无效（请输入 100..599），旧快照已作废")
        self._query = query
        self._query_error = None
        self._session.set_query(query)
        return self._invalidate_ui("本地状态条件已修改 · 旧快照已失效")

    def set_allowed_modules(self, modules: Collection[str] | str) -> DesktopViewState:
        self._modules_input_text = modules if type(modules) is str else ", ".join(str(item) for item in modules)
        try:
            parsed = self._parse_modules(modules)
            query = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=parsed)
        except ContractError:
            return self._set_query_error("invalid_allowed_modules", "允许模块名无效，请使用点分 Python 标识符，旧快照已作废")
        self._query = query
        self._query_error = None
        self._session.set_query(query)
        return self._invalidate_ui("本地模块授权已修改 · 旧快照已失效")

    def set_local_query(self, query: LocalDiagnosticQuery) -> DesktopViewState:
        self._query_error = None
        self._query = query
        if query.kind is QueryKind.HTTP_STATUS and query.status_filter is not None:
            self._status_input_text = str(query.status_filter)
        elif query.kind is QueryKind.MISSING_MODULE:
            self._modules_input_text = ", ".join(sorted(query.allowed_modules))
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
    def _http_app_line_counts(records, target_status: int) -> Counter[tuple[int, int]]:
        target_requests = {
            record.fields.get("request")
            for record in records
            if record.kind == str(RecordKind.REQUEST_GATEWAY)
            and record.fields.get("status") == target_status
            and record.fields.get("request") is not None
        }
        counts: Counter[tuple[int, int]] = Counter()
        for record in records:
            fields = record.fields
            if record.kind == str(RecordKind.REQUEST_RECORD):
                line = fields.get("line")
                if fields.get("status") == target_status and type(line) is int:
                    counts[(record.source, line)] += 1
            elif record.kind == str(RecordKind.REQUEST_APP):
                line = fields.get("line")
                linked = fields.get("request") in target_requests
                direct = fields.get("status") == target_status
                status = fields.get("status")
                if (
                    type(line) is int
                    and (linked or direct)
                    and (status is None or status == target_status)
                ):
                    counts[(record.source, line)] += 1
        return counts

    @staticmethod
    def _source_http_app_line_counts(
        sources: Sequence[Source],
        config: RequestJSONLConfig,
        target_status: int,
        source_scopes: Mapping[int, str],
    ) -> Counter[tuple[int, int]]:
        """Derive target-status source lines directly from ingested JSONL."""
        counts: Counter[tuple[int, int]] = Counter()
        source_records = []
        for source in sources:
            if source.declared_kind is not InputKind.REQUEST_JSONL:
                continue
            adapted = adapt_jsonl_source(source, config=config)
            if adapted.status is SectionStatus.ERROR:
                continue
            for record in adapted.records:
                fields = dict(record.public_fields)
                request = next(
                    (record.raw_fields.get(name) for name in config.request_fields if name in record.raw_fields),
                    None,
                )
                if type(request) in (str, int) and request != "":
                    fields["request"] = request
                if "status" in fields and "event" not in fields and "line" not in fields:
                    kind = RecordKind.REQUEST_GATEWAY
                elif "event" in fields or "line" in fields:
                    kind = RecordKind.REQUEST_APP
                else:
                    kind = RecordKind.REQUEST_RECORD
                scope = source_scopes.get(record.location.source, "shared")
                source_records.append((scope, kind, fields, record.location.source))

        target_requests = {
            (scope, fields["request"])
            for scope, kind, fields, _source_id in source_records
            if kind is RecordKind.REQUEST_GATEWAY
            and fields.get("status") == target_status
            and "request" in fields
        }

        for scope, kind, fields, source_id in source_records:
            if kind not in (RecordKind.REQUEST_APP, RecordKind.REQUEST_RECORD):
                continue
            line = fields.get("line")
            status = fields.get("status")
            linked = (scope, fields.get("request")) in target_requests
            direct = status == target_status
            if (
                type(line) is int
                and (linked or direct)
                and (status is None or status == target_status)
            ):
                counts[(source_id, line)] += 1
        return counts

    def _external_difference(self, candidate: bytes, outcome) -> str:
        issues = list(outcome.report.issues)
        ranked = sorted(
            issues,
            key=lambda issue: (
                0 if issue.severity == "error" else
                1 if issue.severity == "fail" and issue.section == "privacy" else
                2 if issue.severity == "fail" and issue.section == "utility" else
                3 if issue.severity == "review" else 4
            ),
        )
        if not ranked:
            return "外部候选核验未通过 · 请检查候选格式与来源覆盖情况。"
        issue = ranked[0]
        where = []
        if issue.source is not None:
            where.append(f"来源 {issue.source}")
        if issue.line is not None:
            where.append(f"第 {issue.line} 行")
        elif issue.record is not None:
            where.append(f"第 {issue.record} 条")
        location = " · ".join(where)
        if issue.section == "privacy" and issue.severity == "fail":
            return f"{location + ' · ' if location else ''}隐私残留拦截（{issue.code}）· 候选含有不应公开的内容。"
        if self._query.kind in (QueryKind.DEFAULT, QueryKind.HTTP_STATUS) and issue.section == "utility" and issue.severity == "fail":
            target = self._query.status_filter if self._query.kind is QueryKind.HTTP_STATUS else 504
            try:
                candidate_parsed = parse_external_candidate(candidate)
                candidate_counts = self._http_app_line_counts(candidate_parsed.records, target)
                expected_counts = self._source_http_app_line_counts(
                    self._session.sources,
                    self._config,
                    target,
                    self._source_scopes,
                )
                extra = candidate_counts - expected_counts
                missing = expected_counts - candidate_counts
                if extra:
                    (source, candidate_line), _count = next(iter(extra.items()))
                    expected_line = next(
                        (line for (sid, line), count in missing.items() if sid == source and count > 0),
                        None,
                    )
                    if expected_line is not None:
                        return (
                            f"来源 {source} · 第 {candidate_line} 行不对（HTTP {target} 关联错配到第 {candidate_line} 行，"
                            f"来源期望第 {expected_line} 行 · {issue.code}）"
                        )
                    return f"来源 {source} · 第 {candidate_line} 行不对（HTTP {target} 关联错配 · {issue.code}）"
            except Exception:
                pass
        if issue.section == "utility" and issue.severity == "fail":
            return f"{location + ' · ' if location else ''}关联线索与来源期望不符（{issue.code}）。"
        if issue.section == "coverage" and issue.severity == "error":
            return f"{location + ' · ' if location else ''}候选格式错误（{issue.code}）。"
        if self._query.kind is QueryKind.MISSING_MODULE:
            return f"{location + ' · ' if location else ''}缺包线索核验未通过（{issue.code}）。"
        return f"{location + ' · ' if location else ''}候选需复核（{issue.code}）。"

    def audit_external_candidate(self, candidate: bytes):
        from .service import audit_candidate
        query = self._query if self._query.kind is not QueryKind.DEFAULT else None
        outcome = audit_candidate(
            self._session.sources,
            candidate,
            profile=None,
            question=self._session.question,
            config=self._config,
            source_scopes=self._source_scopes,
            allowed_basenames=self._allowed_basenames,
            manual_annotations=self._manual_annotations,
            synthetic_demo=self._synthetic_demo,
            query=query,
        )
        self._busy = False
        self._difference_override = None
        if outcome.exit_code != int(ExitCode.PASS):
            self._difference_override = self._external_difference(candidate, outcome)
            # A failed comparison revokes any previous export approval. The
            # external candidate is never installed as a snapshot.
            self._session.set_query(self._query)
            self._last_export_result = None
        banner = (
            "外部候选核验通过（退出码 0）"
            if outcome.exit_code == int(ExitCode.PASS)
            else f"外部候选核验未通过（退出码 {outcome.exit_code}）· 仅本地显示差异"
        )
        self._state = self._build_state(
            banner=banner,
            report=outcome.report,
            snapshot=(self._session.active_snapshot if outcome.exit_code == int(ExitCode.PASS) else None),
        )
        self._emit()
        return outcome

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
        self._manual_annotations = (*self._manual_annotations, ann)
        self._session.add_manual_annotation(ann)
        return self._invalidate_ui("已添加手动删段/额外遮盖标注 · 请重新核验")

    def add_manual_annotation(self, annotation: ManualAnnotation) -> DesktopViewState:
        """Apply a manual review annotation; strictly forbids KEEP/ignore on high-risk categories."""
        if (
            annotation.action is PolicyAction.KEEP
            and annotation.category in HIGH_RISK_CATEGORIES
        ):
            raise ContractError("high_risk_keep_forbidden")
        self._manual_annotations = (*self._manual_annotations, annotation)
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
        if request_fields is not None:
            self._config = cfg
        if source_scopes is not None:
            self._source_scopes = dict(source_scopes)
        if allowed_basenames is not None:
            self._allowed_basenames = frozenset(allowed_basenames)
        return self._invalidate_ui("已确认字段归属/策略 · 旧快照已失效，请重新核验")

    def begin_prepare_task(self) -> tuple[PrepareToken, Callable[[], PrepareOutcome]]:
        """Start a prepare task returning (token, worker_fn) for thread or deterministic testing."""
        token = self._session.begin_prepare()
        if self._query_error is not None:
            self._busy = False
            self._state = self._build_state(
                banner=f"查询条件无效（{self._query_error}）· 已禁止核验与导出",
                report=None,
                snapshot=None,
            )
            self._emit()

            def _invalid_worker() -> PrepareOutcome:
                issue = IssueRef(
                    code=self._query_error or "invalid_query_mode",
                    section="utility",
                    severity="error",
                )
                report = AuditReport(
                    mode="prepare",
                    profile="mixed",
                    privacy=SectionResult("privacy", SectionStatus.NA),
                    utility=SectionResult("utility", SectionStatus.ERROR, (issue.code,), 0, 1),
                    coverage=SectionResult("coverage", SectionStatus.ERROR, (issue.code,), 0, 1),
                    metrics=CoverageMetrics(
                        source_count=len(self._session.sources),
                        parsed_records=0,
                        effective_entities=0,
                        comparable_links=0,
                        uncovered_segments=0,
                        applicable_queries=0,
                    ),
                    issues=(issue,),
                    issue_count=1,
                    synthetic_demo=False,
                    query_summary=self._query.to_public_summary(),
                    format=REPORT_FORMAT_V2,
                    version=2,
                )
                return PrepareOutcome(
                    report=report,
                    snapshot=None,
                    input_revision=token.input_revision,
                    policy_revision=token.policy_revision,
                )

            return token, _invalid_worker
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
        self._default_input_kind = InputKind.UNKNOWN
        self._query = LocalDiagnosticQuery()
        self._query_error = None
        self._status_input_text = "504"
        self._modules_input_text = ""
        self._allowed_basenames = frozenset()
        self._config = DEFAULT_REQUEST_CONFIG
        self._source_scopes = {}
        self._manual_annotations = ()
        self._synthetic_demo = False
        self._raw_view_visible = False
        self._busy = False
        self._last_export_result = None
        self._difference_override = None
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
        self._difference_override = None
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
    save_picker: Callable[[], Path | str | None] | None = None,
    withdraw: bool = False,
) -> tuple[object, DesktopAppController]:
    """Create thin Tk desktop window wired to DesktopAppController (lazy tkinter import)."""
    import tkinter as tk
    from tkinter import ttk
    from tkinter import filedialog

    from .desktop_proto import TkClipboardAdapter

    root = tk.Tk()
    if withdraw:
        root.withdraw()
    root.title("TraceVeil V2 · 独立核验工作台")
    root.geometry("1040x680")

    active_clipboard: ClipboardAdapter = (
        clipboard if clipboard is not None else TkClipboardAdapter(root)
    )

    class _TkFilePicker:
        def pick_files(self) -> Sequence[Path]:
            chosen = filedialog.askopenfilenames(parent=root, title="选择 TraceVeil 来源文件")
            return tuple(Path(item) for item in chosen)

    active_file_picker = file_picker if file_picker is not None else _TkFilePicker()
    banner_var = tk.StringVar(value="")
    privacy_var = tk.StringVar(value="")
    utility_var = tk.StringVar(value="")
    coverage_var = tk.StringVar(value="")
    clipboard_notice_var = tk.StringVar(value=CLIPBOARD_HISTORY_WARNING)
    question_var = tk.StringVar(value="")
    kind_var = tk.StringVar(value=InputKind.UNKNOWN.value)
    updating_ui = False

    controller_ref: list[DesktopAppController] = []

    def _selected_kind() -> InputKind:
        return InputKind(kind_var.get())

    def _selected_file_kinds() -> list[InputKind] | None:
        selected = _selected_kind()
        return None if selected is InputKind.UNKNOWN else [selected]

    def _selected_text_kind(text: str) -> InputKind:
        selected = _selected_kind()
        return _guess_kind_for_path(Path("input.txt"), text) if selected is InputKind.UNKNOWN else selected

    top_bar = ttk.Frame(root, padding=8)
    top_bar.pack(fill="x")
    ttk.Label(top_bar, text="输入类型").pack(side="left", padx=(4, 0))
    kind_combo = ttk.Combobox(
        top_bar,
        textvariable=kind_var,
        values=(InputKind.UNKNOWN.value, InputKind.TERMINAL_TEXT.value, InputKind.REQUEST_JSONL.value, InputKind.PYTHON_TRACEBACK.value),
        state="readonly",
        width=18,
    )
    kind_combo.pack(side="left", padx=4)
    ttk.Button(
        top_bar,
        text="选择文件",
        command=lambda: controller_ref[0].select_explicit_files(
            declared_kinds=_selected_file_kinds()
        ),
    ).pack(side="left", padx=4)
    ttk.Button(
        top_bar,
        text="新增粘贴来源",
        command=lambda: (
            controller_ref[0].add_pasted_source(
                source_text.get("1.0", "end-1c"),
                declared_kind=_selected_text_kind(source_text.get("1.0", "end-1c")),
            )
            if controller_ref
            and (not controller_ref[0].state.source_labels or controller_ref[0].state.raw_view_visible)
            else None
        ),
    ).pack(side="left", padx=4)
    ttk.Button(
        top_bar,
        text="移除当前来源",
        command=lambda: controller_ref[0].remove_source(controller_ref[0].state.active_source_index)
        if controller_ref[0].state.source_labels
        else None,
    ).pack(side="left", padx=4)
    ttk.Button(top_bar, text="手动删除选中段", command=lambda: _apply_selected_review_issue()).pack(side="left", padx=4)
    ttk.Button(top_bar, text="附加遮盖选中段", command=lambda: _apply_selected_mask()).pack(side="left", padx=4)
    save_btn = ttk.Button(top_bar, text="另存已验文件", command=lambda: _save_verified(), state="disabled")
    save_btn.pack(side="left", padx=4)
    retry_btn = ttk.Button(top_bar, text="重试上次导出", command=lambda: _retry_export(), state="disabled")
    retry_btn.pack(side="left", padx=4)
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
    source_list = tk.Listbox(left_frame, height=4, exportselection=False)
    source_list.pack(fill="x", pady=(0, 4))
    source_text = tk.Text(left_frame, wrap="none", height=18)
    source_text.pack(fill="both", expand=True)
    panes.add(left_frame, weight=1)

    right_frame = ttk.Frame(panes, padding=4)
    question_entry = ttk.Entry(right_frame, textvariable=question_var)
    question_entry.pack(fill="x", pady=(0, 4))
    query_mode_var = tk.StringVar(value="default")
    status_var = tk.StringVar(value="504")
    modules_var = tk.StringVar(value="")
    ttk.Label(right_frame, text="我要排查什么").pack(anchor="w")
    query_summary_var = tk.StringVar(value="当前条件：默认 504 最小化")
    ttk.Label(right_frame, textvariable=query_summary_var, wraplength=460, justify="left").pack(anchor="w")
    query_frame = ttk.LabelFrame(right_frame, text="本地查询条件", padding=4)
    query_frame.pack(fill="x", pady=(0, 4))
    query_combo = ttk.Combobox(
        query_frame,
        textvariable=query_mode_var,
        values=("默认（504 最小化）", "HTTP 状态排查", "Python 缺包排查"),
        state="readonly",
        width=18,
    )
    query_combo.pack(side="left")
    ttk.Label(query_frame, text="状态码").pack(side="left", padx=(6, 1))
    status_entry = ttk.Entry(query_frame, textvariable=status_var, width=6)
    status_entry.pack(side="left", padx=3)
    ttk.Label(query_frame, text="允许模块").pack(side="left", padx=(6, 1))
    modules_entry = ttk.Entry(query_frame, textvariable=modules_var, width=24)
    modules_entry.pack(side="left", padx=3)
    clue_var = tk.StringVar(value="")
    difference_var = tk.StringVar(value="")
    guidance_var = tk.StringVar(value="")
    ttk.Label(right_frame, textvariable=clue_var, wraplength=460, justify="left").pack(fill="x")
    ttk.Label(right_frame, textvariable=difference_var, wraplength=460, justify="left").pack(fill="x")
    ttk.Label(right_frame, textvariable=guidance_var, wraplength=460, justify="left").pack(fill="x")
    preview_text = tk.Text(right_frame, wrap="none", height=18, state="disabled")
    preview_text.pack(fill="both", expand=True)
    panes.add(right_frame, weight=1)

    bottom = ttk.Frame(root, padding=8)
    bottom.pack(fill="x")
    review_list = tk.Listbox(bottom, height=4, exportselection=False)
    review_list.pack(fill="x", pady=(0, 4))
    ttk.Label(bottom, textvariable=privacy_var).pack(anchor="w")
    ttk.Label(bottom, textvariable=utility_var).pack(anchor="w")
    ttk.Label(bottom, textvariable=coverage_var).pack(anchor="w")
    ttk.Label(bottom, textvariable=clipboard_notice_var).pack(anchor="w")

    selected_issue_index = 0

    def _on_question_change(*_args: object) -> None:
        if updating_ui or not controller_ref:
            return
        controller_ref[0].edit_question(question_var.get())

    def _on_source_modified(_event: object | None = None) -> None:
        modified = bool(source_text.edit_modified())
        source_text.edit_modified(False)
        if updating_ui or not modified or not controller_ref:
            return
        if str(source_text.cget("state")) != "normal":
            return

        raw_text = source_text.get("1.0", "end-1c")
        controller = controller_ref[0]
        state = controller.state
        if not state.source_labels:
            # The first real edit creates a paste source and keeps it visible
            # for continued editing instead of replacing it with the hidden
            # source placeholder.
            controller.set_raw_view_visible(True)
            controller.add_pasted_source(raw_text, declared_kind=_selected_text_kind(raw_text))
        else:
            controller.edit_source(state.active_source_index, raw_text)

    def _on_kind_change(_event: object | None = None) -> None:
        if updating_ui or not controller_ref:
            return
        controller_ref[0].set_input_kind(InputKind(kind_var.get()))

    def _on_query_change(_event: object | None = None) -> None:
        if updating_ui or not controller_ref:
            return
        mode = query_mode_var.get()
        try:
            if mode in ("default", "默认（504 最小化）", "默认 504 最小化"):
                controller_ref[0].set_query_mode(mode)
            elif mode in ("http_status", "HTTP 状态排查"):
                controller_ref[0].set_http_status(status_var.get())
            else:
                controller_ref[0].set_allowed_modules(modules_var.get())
        except (ValueError, ContractError):
            controller_ref[0].invalidate_query_input("本地查询条件无效，旧快照已作废")

    def _on_status_write(*_args: object) -> None:
        if updating_ui or not controller_ref:
            return
        controller_ref[0].set_http_status(status_var.get())

    def _on_modules_write(*_args: object) -> None:
        if updating_ui or not controller_ref:
            return
        controller_ref[0].set_allowed_modules(modules_var.get())

    def _on_source_select(_event: object | None = None) -> None:
        if updating_ui or not controller_ref:
            return
        selected = source_list.curselection()
        if selected:
            controller_ref[0].select_source(int(selected[0]))

    def _on_review_select(_event: object | None = None) -> None:
        nonlocal selected_issue_index
        selected = review_list.curselection()
        if selected:
            selected_issue_index = int(selected[0])

    def _selected_issue() -> ActionableIssue | None:
        if not controller_ref:
            return None
        issues = controller_ref[0].state.actionable_issues
        if selected_issue_index < 0 or selected_issue_index >= len(issues):
            return None
        return issues[selected_issue_index]

    def _apply_selected_review_issue() -> None:
        issue = _selected_issue()
        if issue is None or not issue.can_manual_remove:
            return
        if (
            issue.source is None
            or issue.record is None
            or issue.line is None
            or issue.span_start is None
            or issue.span_end is None
        ):
            return
        controller_ref[0].add_manual_removal(
            source=issue.source,
            record=issue.record,
            line=issue.line,
            start=issue.span_start,
            end=issue.span_end,
        )

    def _apply_selected_mask() -> None:
        if not controller_ref:
            return
        issue = _selected_issue()
        if (
            issue is not None
            and issue.source is not None
            and issue.record is not None
            and issue.line is not None
            and issue.span_start is not None
            and issue.span_end is not None
        ):
            controller_ref[0].add_manual_removal(
                source=issue.source,
                record=issue.record,
                line=issue.line,
                start=issue.span_start,
                end=issue.span_end,
            )
            return
        if str(source_text.cget("state")) != "normal":
            return
        ranges = source_text.tag_ranges("sel")
        if len(ranges) != 2:
            return
        start_index, end_index = str(ranges[0]), str(ranges[1])
        start_line, start_col = (int(part) for part in start_index.split("."))
        end_line, end_col = (int(part) for part in end_index.split("."))
        if start_line != end_line or end_col <= start_col:
            return
        raw_lines = controller_ref[0].state.active_raw_text.splitlines(keepends=True)
        line_index = start_line - 1
        if line_index < 0 or line_index >= len(raw_lines):
            return
        line_content = raw_lines[line_index].rstrip("\r\n")
        if end_col > len(line_content):
            return
        line_offset = sum(len(line) for line in raw_lines[:line_index])
        controller_ref[0].add_manual_removal(
            source=controller_ref[0].state.active_source_index + 1,
            record=start_line,
            line=start_line,
            start=line_offset + start_col,
            end=line_offset + end_col,
        )

    def _save_verified() -> None:
        if not controller_ref:
            return
        if not controller_ref[0].state.can_save:
            return
        chosen = save_picker() if save_picker is not None else filedialog.asksaveasfilename(
            parent=root,
            title="另存已验文件",
            defaultextension=".md",
            filetypes=(("TraceVeil share", "*.md"), ("JSON Lines", "*.jsonl")),
        )
        if chosen:
            controller_ref[0].save_verified_snapshot(chosen, confirmed=True)

    def _retry_export() -> None:
        if controller_ref and controller_ref[0].state.can_save and controller_ref[0].state.last_export_result is not None and controller_ref[0].state.last_export_result.can_retry:
            controller_ref[0].retry_last_export()

    question_var.trace_add("write", _on_question_change)
    source_text.bind("<<Modified>>", _on_source_modified)
    kind_combo.bind("<<ComboboxSelected>>", _on_kind_change)
    query_combo.bind("<<ComboboxSelected>>", _on_query_change)
    status_entry.bind("<FocusOut>", _on_query_change)
    modules_entry.bind("<FocusOut>", _on_query_change)
    status_entry.bind("<Return>", _on_query_change)
    modules_entry.bind("<Return>", _on_query_change)
    status_var.trace_add("write", _on_status_write)
    modules_var.trace_add("write", _on_modules_write)
    source_list.bind("<<ListboxSelect>>", _on_source_select)
    review_list.bind("<<ListboxSelect>>", _on_review_select)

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
                clipboard_notice_var.set(state.clipboard_history_notice)
                query_mode_var.set({
                    "default": "默认（504 最小化）",
                    "http_status": "HTTP 状态排查",
                    "missing_module": "Python 缺包排查",
                }.get(state.query_mode, state.query_mode))
                query_summary_var.set(f"当前条件：{state.query_summary}")
                if status_var.get() != state.status_input_text:
                    status_var.set(state.status_input_text)
                if modules_var.get() != state.modules_input_text:
                    modules_var.set(state.modules_input_text)
                clue_var.set("保留线索\n" + ("\n".join(state.retained_clues) or "无"))
                difference_var.set("首次差异\n" + state.first_difference)
                guidance_var.set("下一步\n" + state.next_step_guidance)
                if question_var.get() != state.question_text:
                    question_var.set(state.question_text)
                if source_text.get("1.0", "end-1c") != state.active_raw_text:
                    source_text.configure(state="normal")
                    source_text.delete("1.0", "end")
                    source_text.insert("1.0", state.active_raw_text)
                source_text.edit_modified(False)
                source_text.configure(
                    state=("normal" if not state.source_labels or state.raw_view_visible else "disabled")
                )
                source_list.delete(0, "end")
                for label in state.source_labels:
                    source_list.insert("end", label)
                if state.source_labels:
                    source_list.selection_clear(0, "end")
                    source_list.selection_set(state.active_source_index)
                    source_list.activate(state.active_source_index)
                if state.source_kinds:
                    kind_var.set(state.source_kinds[state.active_source_index].value)
                else:
                    kind_var.set(state.input_kind.value)
                review_list.delete(0, "end")
                for issue in state.actionable_issues:
                    location = []
                    if issue.source is not None:
                        location.append(f"来源 {issue.source}")
                    if issue.line is not None:
                        location.append(f"第 {issue.line} 行")
                    review_list.insert(
                        "end",
                        f"{' '.join(location)} {issue.code} · {issue.guidance}".strip(),
                    )
                if state.actionable_issues:
                    review_list.selection_clear(0, "end")
                    review_list.selection_set(min(selected_issue_index, len(state.actionable_issues) - 1))
                    review_list.activate(min(selected_issue_index, len(state.actionable_issues) - 1))
                if preview_text.get("1.0", "end-1c") != state.preview_text:
                    preview_text.configure(state="normal")
                    preview_text.delete("1.0", "end")
                    preview_text.insert("1.0", state.preview_text)
                preview_text.configure(state="disabled")
                copy_btn.configure(state="normal" if state.can_copy else "disabled")
                save_btn.configure(state="normal" if state.can_save else "disabled")
                retry_enabled = bool(
                    state.can_save
                    and state.last_export_result is not None
                    and state.last_export_result.can_retry
                )
                retry_btn.configure(state="normal" if retry_enabled else "disabled")
            finally:
                updating_ui = False

    def _on_close() -> None:
        if controller_ref:
            controller_ref[0].close()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", _on_close)

    controller = DesktopAppController(
        active_clipboard,
        file_picker=active_file_picker,
        view=_View(),
        dispatcher=_TkDispatcher(root),
    )
    controller_ref.append(controller)
    root.update_idletasks()
    return root, controller
