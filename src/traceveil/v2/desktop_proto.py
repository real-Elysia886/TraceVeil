"""Synthetic-data-driven desktop prototype with testable controller & thin Tk view (V2-02-07).

Design invariants:
- Zero clipboard reads, zero file-picker prompts, and zero history loading on startup.
- Strictly limited to copying the known bundled frozen safe demo sample bytes
  (``demo_share_v1.md`` / ``demo_share_v1.jsonl``).
- Any edit to input text, question, or preview immediately increments revision,
  drops the approved snapshot, and disables copying.
- ``tkinter`` is imported lazily so CLI and headless environments remain unaffected.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, Sequence

from .candidate_parser import parse_external_candidate
from .contracts import EnvelopeFormat, SectionStatus
from .demo_sample import BUNDLED_CASE504_DIR, DEMO_QUESTION, load_frozen_demo_bytes

EXPECTED_DEMO_POSITIONS: tuple[tuple[int, int], ...] = ((1, 1), (1, 2), (2, 1), (2, 2))


class ClipboardAdapter(Protocol):
    """Write-only clipboard abstraction; prototype never reads user clipboard."""

    def write_text(self, text: str) -> None: ...


class FilePickerAdapter(Protocol):
    """Explicit file selection abstraction; never invoked automatically."""

    def pick_files(self) -> Sequence[Path]: ...


class ViewAdapter(Protocol):
    """Thin view callback receiving immutable view state snapshots."""

    def render(self, state: PrototypeViewState) -> None: ...


@dataclass(frozen=True, slots=True)
class PrototypeViewState:
    """Immutable UI state snapshot rendered by thin desktop views."""

    revision: int
    demo_loaded: bool
    modified_since_demo: bool
    envelope_format: EnvelopeFormat
    active_source_index: int
    source_labels: tuple[str, ...]
    source_texts: tuple[str, ...]
    question_text: str
    preview_text: str
    privacy_status: SectionStatus
    utility_status: SectionStatus
    coverage_status: SectionStatus
    privacy_summary: str
    utility_summary: str
    coverage_summary: str
    can_copy: bool
    status_banner: str


def _load_bundled_demo_sources() -> tuple[tuple[str, ...], tuple[str, ...]]:
    gateway_text = (BUNDLED_CASE504_DIR / "gateway.jsonl").read_text(encoding="utf-8")
    app_text = (BUNDLED_CASE504_DIR / "app.jsonl").read_text(encoding="utf-8")
    return ("来源 1 · gateway.jsonl (合成)", "来源 2 · app.jsonl (合成)"), (gateway_text, app_text)


def _known_safe_demo_payloads() -> dict[EnvelopeFormat, bytes]:
    return {
        EnvelopeFormat.MARKDOWN: load_frozen_demo_bytes(EnvelopeFormat.MARKDOWN),
        EnvelopeFormat.JSONL: load_frozen_demo_bytes(EnvelopeFormat.JSONL),
    }


class DesktopPrototypeController:
    """Headless testable controller for the V2-02-07 synthetic-data desktop prototype."""

    def __init__(
        self,
        clipboard: ClipboardAdapter,
        *,
        file_picker: FilePickerAdapter | None = None,
        view: ViewAdapter | None = None,
    ) -> None:
        self._clipboard = clipboard
        self._file_picker = file_picker
        self._view = view
        self._revision = 1
        self._approved_bytes: bytes | None = None
        self._approved_revision: int | None = None
        self._state = self._make_empty_state(revision=self._revision)
        self._emit()

    @property
    def state(self) -> PrototypeViewState:
        return self._state

    def _emit(self) -> None:
        if self._view is not None:
            self._view.render(self._state)

    @staticmethod
    def _make_empty_state(*, revision: int, fmt: EnvelopeFormat = EnvelopeFormat.MARKDOWN) -> PrototypeViewState:
        return PrototypeViewState(
            revision=revision,
            demo_loaded=False,
            modified_since_demo=False,
            envelope_format=fmt,
            active_source_index=0,
            source_labels=(),
            source_texts=(),
            question_text="",
            preview_text="",
            privacy_status=SectionStatus.NA,
            utility_status=SectionStatus.NA,
            coverage_status=SectionStatus.NA,
            privacy_summary="未加载内容（启动时不读取剪贴板或历史）",
            utility_summary="未执行查询核验",
            coverage_summary="未选择来源",
            can_copy=False,
            status_banner="就绪 · 点击“加载 504 合成演示”查看内置安全样本（原型仅允许复制已知内置示例）",
        )

    def load_demo(self, envelope_format: EnvelopeFormat | None = None) -> PrototypeViewState:
        """Load the bundled synthetic 504 demo sources and frozen verified sample."""
        fmt = envelope_format or self._state.envelope_format
        if not isinstance(fmt, EnvelopeFormat):
            raise ValueError("invalid_envelope_format")
        safe_payloads = _known_safe_demo_payloads()
        frozen_bytes = safe_payloads[fmt]
        parsed = parse_external_candidate(frozen_bytes, expected_positions=EXPECTED_DEMO_POSITIONS)
        if parsed.status is not SectionStatus.PASS:
            # Fail closed: never allow copying if frozen sample fails independent alignment.
            self._revision += 1
            self._approved_bytes = None
            self._approved_revision = None
            self._state = PrototypeViewState(
                revision=self._revision,
                demo_loaded=False,
                modified_since_demo=False,
                envelope_format=fmt,
                active_source_index=0,
                source_labels=(),
                source_texts=(),
                question_text="",
                preview_text="",
                privacy_status=SectionStatus.REVIEW,
                utility_status=SectionStatus.REVIEW,
                coverage_status=parsed.status,
                privacy_summary="内置样本未通过核验，已禁用复制",
                utility_summary="内置样本未通过核验",
                coverage_summary="来源对齐失败",
                can_copy=False,
                status_banner="内置样本核验异常：复制已禁用",
            )
            self._emit()
            return self._state

        labels, texts = _load_bundled_demo_sources()
        self._revision += 1
        self._approved_bytes = frozen_bytes
        self._approved_revision = self._revision
        self._state = PrototypeViewState(
            revision=self._revision,
            demo_loaded=True,
            modified_since_demo=False,
            envelope_format=fmt,
            active_source_index=0,
            source_labels=labels,
            source_texts=texts,
            question_text=DEMO_QUESTION,
            preview_text=frozen_bytes.decode("utf-8"),
            privacy_status=SectionStatus.PASS,
            utility_status=SectionStatus.PASS,
            coverage_status=SectionStatus.PASS,
            privacy_summary="已移除合成凭据与本机路径前缀；零原值残留（仅内置合成样本）",
            utility_summary="唯一命中 (G1, A1, TimeoutError, 42)；与等量错配 A2 区分",
            coverage_summary="2 份来源 / 4 条记录完整对齐；仅限合成演示，未开启真实输入放行",
            can_copy=True,
            status_banner="内置 504 合成示例已核验 · 可复制安全示例（修改任意内容后将立即禁用复制）",
        )
        self._emit()
        return self._state

    def select_source(self, index: int) -> PrototypeViewState:
        """Switch which input source is shown on the left pane without altering approval."""
        if not self._state.source_texts:
            return self._state
        if index < 0 or index >= len(self._state.source_texts):
            raise IndexError("source index out of range")
        if index == self._state.active_source_index:
            return self._state
        s = self._state
        self._state = PrototypeViewState(
            revision=s.revision,
            demo_loaded=s.demo_loaded,
            modified_since_demo=s.modified_since_demo,
            envelope_format=s.envelope_format,
            active_source_index=index,
            source_labels=s.source_labels,
            source_texts=s.source_texts,
            question_text=s.question_text,
            preview_text=s.preview_text,
            privacy_status=s.privacy_status,
            utility_status=s.utility_status,
            coverage_status=s.coverage_status,
            privacy_summary=s.privacy_summary,
            utility_summary=s.utility_summary,
            coverage_summary=s.coverage_summary,
            can_copy=s.can_copy,
            status_banner=s.status_banner,
        )
        self._emit()
        return self._state

    def set_envelope_format(self, envelope_format: EnvelopeFormat) -> PrototypeViewState:
        """Switch preview envelope format (Markdown vs JSONL)."""
        if not isinstance(envelope_format, EnvelopeFormat):
            raise ValueError("invalid_envelope_format")
        if self._state.demo_loaded and not self._state.modified_since_demo:
            return self.load_demo(envelope_format=envelope_format)
        s = self._state
        self._revision += 1
        self._approved_bytes = None
        self._approved_revision = None
        self._state = PrototypeViewState(
            revision=self._revision,
            demo_loaded=s.demo_loaded,
            modified_since_demo=s.modified_since_demo,
            envelope_format=envelope_format,
            active_source_index=s.active_source_index,
            source_labels=s.source_labels,
            source_texts=s.source_texts,
            question_text=s.question_text,
            preview_text=s.preview_text,
            privacy_status=s.privacy_status,
            utility_status=s.utility_status,
            coverage_status=s.coverage_status,
            privacy_summary=s.privacy_summary,
            utility_summary=s.utility_summary,
            coverage_summary=s.coverage_summary,
            can_copy=False,
            status_banner=s.status_banner,
        )
        self._emit()
        return self._state

    def _invalidate_for_edit(
        self,
        *,
        source_labels: tuple[str, ...],
        source_texts: tuple[str, ...],
        active_source_index: int,
        question_text: str,
        preview_text: str,
    ) -> PrototypeViewState:
        self._revision += 1
        self._approved_bytes = None
        self._approved_revision = None
        self._state = PrototypeViewState(
            revision=self._revision,
            demo_loaded=False,
            modified_since_demo=True,
            envelope_format=self._state.envelope_format,
            active_source_index=active_source_index,
            source_labels=source_labels,
            source_texts=source_texts,
            question_text=question_text,
            preview_text=preview_text,
            privacy_status=SectionStatus.REVIEW,
            utility_status=SectionStatus.REVIEW,
            coverage_status=SectionStatus.REVIEW,
            privacy_summary="内容已修改，未重新核验：原型阶段禁止复制自定义文本",
            utility_summary="内容已修改，线索结论已失效",
            coverage_summary="自定义编辑需接入完整独立核验服务后方可放行",
            can_copy=False,
            status_banner="已检测到修改 · 示例复制已立即禁用（请重新加载内置演示或清空）",
        )
        self._emit()
        return self._state

    def edit_source(self, index: int, new_text: str) -> PrototypeViewState:
        """Record an edit to a source pane and immediately revoke copy permission."""
        texts = list(self._state.source_texts)
        labels = list(self._state.source_labels)
        if not texts:
            texts = [new_text]
            labels = ["手动粘贴内容（未核验）"]
            active = 0
        else:
            if index < 0 or index >= len(texts):
                raise IndexError("source index out of range")
            texts[index] = new_text
            active = index
        return self._invalidate_for_edit(
            source_labels=tuple(labels),
            source_texts=tuple(texts),
            active_source_index=active,
            question_text=self._state.question_text,
            preview_text=self._state.preview_text,
        )

    def edit_question(self, new_question: str) -> PrototypeViewState:
        """Record an edit to the question field and immediately revoke copy permission."""
        return self._invalidate_for_edit(
            source_labels=self._state.source_labels,
            source_texts=self._state.source_texts,
            active_source_index=self._state.active_source_index,
            question_text=new_question,
            preview_text=self._state.preview_text,
        )

    def edit_preview(self, new_preview: str) -> PrototypeViewState:
        """Record any edit to preview text and immediately revoke copy permission."""
        return self._invalidate_for_edit(
            source_labels=self._state.source_labels,
            source_texts=self._state.source_texts,
            active_source_index=self._state.active_source_index,
            question_text=self._state.question_text,
            preview_text=new_preview,
        )

    def select_explicit_files(self) -> PrototypeViewState:
        """Invoke explicit file picker only when requested by user; never enables demo copy."""
        if self._file_picker is None:
            return self._state
        picked = tuple(self._file_picker.pick_files())
        if not picked:
            return self._state
        labels = tuple(f"已选来源 {idx}" for idx, _ in enumerate(picked, 1))
        placeholders = tuple("[原型仅预览内置合成案例；未启用外部文件复制]" for _ in picked)
        return self._invalidate_for_edit(
            source_labels=labels,
            source_texts=placeholders,
            active_source_index=0,
            question_text=self._state.question_text,
            preview_text="",
        )

    def copy_candidate(self) -> bool:
        """Copy ONLY the approved, unmodified bundled safe demo snapshot bytes."""
        if not self._state.can_copy:
            return False
        if self._approved_bytes is None or self._approved_revision != self._state.revision:
            return False
        safe_values = set(_known_safe_demo_payloads().values())
        if self._approved_bytes not in safe_values:
            return False
        self._clipboard.write_text(self._approved_bytes.decode("utf-8"))
        return True

    def clear(self) -> PrototypeViewState:
        """Clear all displayed inputs, preview, and approval state without touching clipboard."""
        self._revision += 1
        self._approved_bytes = None
        self._approved_revision = None
        self._state = self._make_empty_state(
            revision=self._revision,
            fmt=self._state.envelope_format,
        )
        self._emit()
        return self._state


class TkClipboardAdapter:
    """Thin Tk clipboard adapter (write-only; never reads user clipboard)."""

    def __init__(self, root: object) -> None:
        self._root = root

    def write_text(self, text: str) -> None:
        self._root.clipboard_clear()  # type: ignore[attr-defined]
        self._root.clipboard_append(text)  # type: ignore[attr-defined]
        self._root.update_idletasks()  # type: ignore[attr-defined]


def create_tk_prototype(
    *,
    clipboard: ClipboardAdapter | None = None,
    file_picker: FilePickerAdapter | None = None,
    withdraw: bool = False,
) -> tuple[object, DesktopPrototypeController]:
    """Create the thin Tk desktop prototype window lazily importing tkinter."""
    import tkinter as tk
    from tkinter import ttk

    root = tk.Tk()
    if withdraw:
        root.withdraw()
    root.title("TraceVeil V2 · 合成演示桌面原型")
    root.geometry("980x640")

    active_clipboard: ClipboardAdapter = (
        clipboard if clipboard is not None else TkClipboardAdapter(root)
    )

    banner_var = tk.StringVar(value="")
    privacy_var = tk.StringVar(value="")
    utility_var = tk.StringVar(value="")
    coverage_var = tk.StringVar(value="")
    source_var = tk.StringVar(value="")
    question_var = tk.StringVar(value="")

    updating_ui = False

    top_bar = ttk.Frame(root, padding=8)
    top_bar.pack(fill="x")

    controller_ref: list[DesktopPrototypeController] = []

    def _on_load_demo() -> None:
        controller_ref[0].load_demo()

    def _on_switch_source() -> None:
        ctrl = controller_ref[0]
        if len(ctrl.state.source_texts) > 1:
            next_idx = (ctrl.state.active_source_index + 1) % len(ctrl.state.source_texts)
            ctrl.select_source(next_idx)

    def _on_copy() -> None:
        controller_ref[0].copy_candidate()

    def _on_clear() -> None:
        controller_ref[0].clear()

    load_btn = ttk.Button(top_bar, text="加载 504 合成演示", command=_on_load_demo)
    load_btn.pack(side="left", padx=4)
    switch_btn = ttk.Button(top_bar, text="切换来源", command=_on_switch_source)
    switch_btn.pack(side="left", padx=4)
    copy_btn = ttk.Button(top_bar, text="复制安全示例", command=_on_copy, state="disabled")
    copy_btn.pack(side="left", padx=4)
    clear_btn = ttk.Button(top_bar, text="清空", command=_on_clear)
    clear_btn.pack(side="left", padx=4)

    banner_label = ttk.Label(root, textvariable=banner_var, padding=(10, 4))
    banner_label.pack(fill="x")

    panes = ttk.PanedWindow(root, orient="horizontal")
    panes.pack(fill="both", expand=True, padx=8, pady=4)

    left_frame = ttk.Frame(panes, padding=4)
    ttk.Label(left_frame, textvariable=source_var).pack(anchor="w")
    input_text = tk.Text(left_frame, wrap="none", height=20)
    input_text.pack(fill="both", expand=True)
    panes.add(left_frame, weight=1)

    right_frame = ttk.Frame(panes, padding=4)
    ttk.Label(right_frame, text="可分享预览（traceveil-share-v1）").pack(anchor="w")
    question_entry = ttk.Entry(right_frame, textvariable=question_var)
    question_entry.pack(fill="x", pady=(0, 4))
    preview_text = tk.Text(right_frame, wrap="none", height=20)
    preview_text.pack(fill="both", expand=True)
    panes.add(right_frame, weight=1)

    bottom_frame = ttk.Frame(root, padding=8)
    bottom_frame.pack(fill="x")
    ttk.Label(bottom_frame, textvariable=privacy_var).pack(anchor="w")
    ttk.Label(bottom_frame, textvariable=utility_var).pack(anchor="w")
    ttk.Label(bottom_frame, textvariable=coverage_var).pack(anchor="w")

    def _on_input_key(_event: object) -> None:
        if updating_ui or not controller_ref:
            return
        ctrl = controller_ref[0]
        ctrl.edit_source(ctrl.state.active_source_index, input_text.get("1.0", "end-1c"))

    def _on_preview_key(_event: object) -> None:
        if updating_ui or not controller_ref:
            return
        controller_ref[0].edit_preview(preview_text.get("1.0", "end-1c"))

    def _on_question_key(_event: object) -> None:
        if updating_ui or not controller_ref:
            return
        controller_ref[0].edit_question(question_var.get())

    input_text.bind("<KeyRelease>", _on_input_key)
    preview_text.bind("<KeyRelease>", _on_preview_key)
    question_entry.bind("<KeyRelease>", _on_question_key)

    class _TkView:
        def render(self, state: PrototypeViewState) -> None:
            nonlocal updating_ui
            updating_ui = True
            try:
                banner_var.set(state.status_banner)
                privacy_var.set(f"隐私 [{state.privacy_status}]: {state.privacy_summary}")
                utility_var.set(f"线索 [{state.utility_status}]: {state.utility_summary}")
                coverage_var.set(f"覆盖 [{state.coverage_status}]: {state.coverage_summary}")
                if state.source_labels:
                    source_var.set(state.source_labels[state.active_source_index])
                    active_text = state.source_texts[state.active_source_index]
                else:
                    source_var.set("输入材料（空）")
                    active_text = ""
                if input_text.get("1.0", "end-1c") != active_text:
                    input_text.delete("1.0", "end")
                    input_text.insert("1.0", active_text)
                if question_var.get() != state.question_text:
                    question_var.set(state.question_text)
                if preview_text.get("1.0", "end-1c") != state.preview_text:
                    preview_text.delete("1.0", "end")
                    preview_text.insert("1.0", state.preview_text)
                copy_btn.configure(state="normal" if state.can_copy else "disabled")
            finally:
                updating_ui = False

    controller = DesktopPrototypeController(
        active_clipboard,
        file_picker=file_picker,
        view=_TkView(),
    )
    controller_ref.append(controller)
    root.update_idletasks()
    return root, controller
