"""Local brief preview. All clipboard, picker and Tk calls run on the UI thread."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path
from threading import Thread
from typing import TYPE_CHECKING

from .adapter_jsonl import DEFAULT_REQUEST_CONFIG
from .brief import MAX_BRIEF_BYTES, BriefResult, audit_brief, prepare_brief
from .contracts import ContractError, InputKind, IssueRef, LocalDiagnosticQuery, QueryKind, SectionStatus
from .desktop_layout import fit_window
from .http_layout import DEFAULT_HTTP_LAYOUT, HTTPLayout, read_http_layout
from .reply import MAX_REPLY_BYTES, ReplyCheck, check_reply, reply_cell_spans
from .safe_io import ensure_output_not_input, write_exclusive_bytes

if TYPE_CHECKING:
    import tkinter as tk
    from .desktop_app import MainThreadDispatcher
    from .desktop_proto import ClipboardAdapter
    from .service import PrepareSession


def _problem(code: str) -> BriefResult:
    return BriefResult(SectionStatus.ERROR, IssueRef(code, 'coverage', 'error'))


class BriefPreview:
    """Pin one read-only revision. A stale preview can never authorize export."""

    def __init__(self, session: PrepareSession, paths: Sequence[Path | None], clipboard: ClipboardAdapter):
        self._session = session
        self._revision = session.input_revision, session.policy_revision
        self._paths = tuple(paths)
        self._clipboard = clipboard
        self._sources = session.sources
        self._query = session.query
        if self._query.kind is QueryKind.DEFAULT:
            self._query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=504)
        self._blocked = None
        if session.question_error or session.query_error or not self._sources:
            self._blocked = 'brief_invalid_input'
        elif (session.config != DEFAULT_REQUEST_CONFIG or session.source_scopes or session.manual_annotations
              or session.question_removals or session.profile is not None):
            self._blocked = 'brief_unsupported_policy'
        self._generation = 0
        self._closed = False
        self._verified: bytes | None = None
        self._baseline: tuple[bytes, str, bool, HTTPLayout] | None = None
        self._reply_job = 0
        self.demo_status = self._query.status_filter if session.synthetic_demo else None
        self._layout: HTTPLayout | None = DEFAULT_HTTP_LAYOUT
        self._layout_path: Path | None = None
        self.supports_layout = (not self._blocked and not session.synthetic_demo
                                and self._query.kind is QueryKind.HTTP_STATUS
                                and all(s.declared_kind is InputKind.REQUEST_JSONL for s in self._sources))

    @property
    def current(self) -> bool:
        return not self._closed and self._revision == (self._session.input_revision, self._session.policy_revision)

    @property
    def payload(self) -> bytes | None:
        return self._verified if self.current else None

    @property
    def can_check_reply(self) -> bool:
        return self.current and self._baseline is not None

    @property
    def input_size(self) -> int:
        return sum(len(s.raw_bytes) for s in self._sources)

    @property
    def layout_summary(self) -> str:
        if self._layout is None:
            return '配置未就绪 · 请重新选择或恢复默认'
        if self._layout_path is None:
            return '默认字段 · 所有来源共享请求标识'
        groups = self._layout.groups
        label = '、'.join(f'S{i} → 组{g}' for i, g in enumerate(groups, 1)) if groups else '所有来源共享请求标识'
        return '已加载本地配置 · ' + label

    def reset_layout(self) -> None:
        """Discard the old grant before restoring the built-in binding."""
        self._generation += 1
        self._verified = None
        self._baseline = None
        self._layout = DEFAULT_HTTP_LAYOUT
        self._layout_path = None

    def close(self) -> None:
        self._closed = True
        self._verified = None
        self._baseline = None
        self._layout = None
        self._layout_path = None

    def start(self, lang: str, dispatcher: MainThreadDispatcher, on_result: Callable[[BriefResult], None],
              *, candidate: Path | None = None, layout_path: Path | None = None, ask_table: bool = False) -> Thread:
        """Revoke before every new job. A disk audit does not grant copy rights."""
        self._generation += 1
        job = self._generation
        self._verified = None
        self._baseline = None
        if layout_path is not None:
            self._layout = None
            self._layout_path = layout_path
        pinned = self._layout

        def finish(result: BriefResult, layout: HTTPLayout | None, data: bytes | None) -> None:
            if self._closed or job != self._generation:
                return
            if not self.current:
                result = _problem('brief_stale')
            elif layout_path is not None:
                self._layout = layout
            if result.exit_code == 0 and layout is not None:
                if candidate is None:
                    self._verified = data = result.payload_bytes
                if data is not None:
                    self._baseline = data, lang, ask_table, layout
            on_result(result)

        def work() -> None:
            layout = pinned
            data = None
            try:
                if self._blocked:
                    raise ContractError(self._blocked)
                if layout_path is not None:
                    if not self.supports_layout or candidate is not None:
                        raise ContractError('incompatible_query_fields')
                    parsed = read_http_layout(layout_path)
                    parsed.scopes(len(self._sources))
                    layout = parsed
                if layout is None:
                    raise ContractError('invalid_http_layout')
                if candidate is not None:
                    with candidate.open('rb') as stream:
                        data = stream.read(MAX_BRIEF_BYTES + 1)
                    result = audit_brief(self._sources, data, self._query, lang=lang, layout=layout, ask_table=ask_table)
                else:
                    result = prepare_brief(self._sources, self._query, lang=lang, layout=layout, ask_table=ask_table)
            except ContractError as exc:
                result = _problem(exc.code)
            except OSError:
                result = _problem('source_read_error')
            except Exception:
                result = _problem('internal_error')
            dispatcher.dispatch(lambda: finish(result, layout, data))

        thread = Thread(target=work, daemon=True)
        thread.start()
        return thread

    def cancel_reply(self) -> None:
        self._reply_job += 1

    def start_reply(self, reply: bytes, dispatcher: MainThreadDispatcher,
                    on_result: Callable[[ReplyCheck], None]) -> Thread | None:
        """Tie the answer to the reviewed bytes and UI edit, never to a mutable file path."""
        self.cancel_reply()
        job = self._reply_job
        generation = self._generation
        if not self.can_check_reply:
            return None
        data, lang, ask_table, layout = self._baseline

        def finish(result: ReplyCheck) -> None:
            if job == self._reply_job and generation == self._generation and self.can_check_reply:
                on_result(result)

        def work() -> None:
            try:
                result = check_reply(self._sources, data, reply, self._query, lang=lang,
                                     layout=layout, ask_table=ask_table)
            except Exception:
                result = ReplyCheck(SectionStatus.ERROR, 'brief_not_verified', brief_issue='internal_error')
            dispatcher.dispatch(lambda: finish(result))

        thread = Thread(target=work, daemon=True)
        thread.start()
        return thread

    def copy(self) -> str:
        data = self.payload
        if data is None:
            return 'brief_stale'
        try:
            self._clipboard.write_text(data.decode('utf-8'))
        except Exception:
            return 'clipboard_write_error'
        return 'copied'

    def save(self, dest: Path) -> str:
        data = self.payload
        if data is None:
            return 'brief_stale'
        try:
            ensure_output_not_input(dest, [*self._paths, self._layout_path])
            write_exclusive_bytes(dest, data)
        except ContractError as exc:
            return exc.code
        return 'saved'


class BriefWindow:
    """Separate the actual share text from local-only counts and audit results."""

    def __init__(self, root: tk.Tk, preview: BriefPreview, dispatcher: MainThreadDispatcher,
                 save_picker: Callable[[], Path | str | None] | None = None):
        import tkinter as tk
        from tkinter import ttk

        self.preview = preview
        self.dispatcher = dispatcher
        self.save_picker = save_picker
        self.reply: ReplyWindow | None = None
        window = self.window = tk.Toplevel(root)
        window.title('TraceVeil · AI / Issue 排障摘要')
        fit_window(window, (780, 550), (600, 430))
        window.transient(root)
        window.protocol('WM_DELETE_WINDOW', self.close)
        window.bind('<Escape>', lambda _: self.close())
        window.bind('<Destroy>', lambda e: preview.close() if e.widget is window else None, add='+')
        top = ttk.Frame(window, padding=(16, 14, 16, 6))
        top.pack(fill='x')
        ttk.Label(top, text='排障摘要', font=('Microsoft YaHei UI', 15, 'bold')).pack(side='left')
        self.ask_table = tk.BooleanVar(window)
        self.table_btn = ttk.Checkbutton(top, text='请对方按表回复', variable=self.ask_table, command=self.run)
        self.table_btn.pack(side='left', padx=(16, 6))
        self.reply_btn = ttk.Button(top, text='核对回复…', command=self.open_reply)
        self.reply_btn.pack(side='left')
        self.lang = tk.StringVar(window, value='zh')
        self.language = ttk.Combobox(top, textvariable=self.lang, values=('zh', 'en'), width=5, state='readonly')
        self.language.pack(side='right')
        self.language.bind('<<ComboboxSelected>>', lambda _: self.run())
        ttk.Label(top, text='分享语言  ').pack(side='right')
        self.layout_label = tk.StringVar(window, value=preview.layout_summary)
        self._layout_controls = ()
        if preview.supports_layout:
            policy = ttk.Frame(window, padding=(16, 4, 16, 8))
            policy.pack(fill='x')
            self.layout_btn = ttk.Button(policy, text='选择字段配置…', command=self.choose_layout)
            self.default_btn = ttk.Button(policy, text='恢复默认', command=self.restore_layout)
            self._layout_controls = (self.layout_btn, self.default_btn)
            for button in self._layout_controls:
                button.pack(side='left', padx=(0, 6))
            ttk.Label(policy, textvariable=self.layout_label, wraplength=335, justify='left').pack(side='left')
        self.message = tk.StringVar(window)
        self.detail = tk.StringVar(window)
        self.status = ttk.Label(window, textvariable=self.message, padding=(16, 2), font=('Microsoft YaHei UI', 10, 'bold'))
        self.status.pack(fill='x')
        ttk.Label(window, textvariable=self.detail, wraplength=550, justify='left', padding=(16, 4)).pack(fill='x')
        actions = ttk.Frame(window, padding=(16, 8, 16, 14))
        actions.pack(fill='x', side='bottom')
        self.copy_btn = ttk.Button(actions, text='复制摘要', command=self.copy)
        self.save_btn = ttk.Button(actions, text='另存摘要', command=self.save)
        self.audit_btn = ttk.Button(actions, text='复验已有摘要', command=self.audit)
        self.refresh_btn = ttk.Button(actions, text='重新生成', command=self.run)
        for button in (self.copy_btn, self.save_btn, self.audit_btn, self.refresh_btn):
            button.pack(side='left', padx=(0, 6))
        ttk.Button(actions, text='关闭', command=self.close).pack(side='right')
        ttk.Label(window, text='仅复制或保存上方摘要。剪贴板历史可能留存内容，分享前请人工复核。',
                  padding=(16, 2), wraplength=550).pack(side='bottom', fill='x')
        body = ttk.Frame(window, padding=(16, 8))
        body.pack(fill='both', expand=True)
        scroll = ttk.Scrollbar(body)
        scroll.pack(side='right', fill='y')
        self.text = tk.Text(body, wrap='word', state='disabled', background='#f2f6f7', foreground='#142f38',
                            relief='flat', padx=14, pady=12, font=('Microsoft YaHei UI', 10), spacing3=3,
                            exportselection=False, yscrollcommand=scroll.set)
        self.text.pack(fill='both', expand=True)
        scroll.configure(command=self.text.yview)
        self.run()

    def _show(self, content: str = '') -> None:
        self.text.configure(state='normal')
        self.text.delete('1.0', 'end')
        self.text.insert('1.0', content)
        self.text.configure(state='disabled')
        for button in (self.copy_btn, self.save_btn):
            button.configure(state='normal' if content else 'disabled')

    def choose_layout(self) -> None:
        from tkinter import filedialog

        path = filedialog.askopenfilename(parent=self.window, title='仅为本次摘要选择字段配置',
                                          filetypes=(('TraceVeil HTTP 布局', '*.json'),))
        if path:
            self.run(layout_path=Path(path))

    def restore_layout(self) -> None:
        self.preview.reset_layout()
        self.run()

    def run(self, candidate: Path | None = None, *, layout_path: Path | None = None) -> None:
        if self.reply:
            self.reply.close()
            self.reply = None
        self.reply_btn.configure(state='disabled')
        self._show()
        self.layout_label.set('正在读取配置…' if layout_path else self.preview.layout_summary)
        self.message.set('正在本机核验…')
        self.detail.set('仅保留当前问题的答案。自填标题和日志消息不会进入摘要。')
        self.status.configure(foreground='#304c64')
        self.language.configure(state='disabled')
        for button in (self.audit_btn, self.refresh_btn, self.table_btn, *self._layout_controls):
            button.configure(state='disabled')
        self.preview.start(self.lang.get(), self.dispatcher, self._finish,
                           candidate=candidate, layout_path=layout_path, ask_table=self.ask_table.get())

    def _finish(self, result: BriefResult) -> None:
        self.layout_label.set(self.preview.layout_summary)
        self.language.configure(state='readonly')
        for button in (self.audit_btn, self.refresh_btn, self.table_btn, *self._layout_controls):
            button.configure(state='normal')
        self.reply_btn.configure(state='normal' if self.preview.can_check_reply else 'disabled')
        if result.issue:
            issue = result.issue
            position = f'  ·  S{issue.source}' if issue.source else ''
            if issue.record and position:
                position += f'#{issue.record}'
            self.status.configure(foreground='#994014')
            label = {'fail': '核验拦截', 'review': '需要复核', 'error': '输入错误'}[result.status]
            self.message.set(f'{label}{position}  ·  {issue.code}')
            self.detail.set(result.guidance)
            return
        data = self.preview.payload
        self.status.configure(foreground='#096555')
        self.message.set(('摘要核验通过' if data else '所选文件复验通过') + f'  ·  {result.answer_count} 条答案')
        self.detail.set(f'原文 {self.preview.input_size:,} 字节，摘要 {result.byte_length:,} 字节。' +
                        ('仅保留所选问题的证据，不含自填标题和日志消息。' if data else '如需复制，请重新生成摘要。'))
        if data:
            self._show(data.decode('utf-8'))

    def open_reply(self) -> None:
        if not self.preview.can_check_reply:
            return
        if self.reply and self.reply.window.winfo_exists():
            self.reply.window.lift()
            return
        self.reply = ReplyWindow(self.window, self.preview, self.dispatcher)

    def copy(self) -> None:
        code = self.preview.copy()
        self.detail.set('已复制核验通过的摘要。' if code == 'copied' else f'无法复制，请重新生成或另存文件（{code}）。')

    def save(self) -> None:
        from tkinter import filedialog
        path = self.save_picker() if self.save_picker else filedialog.asksaveasfilename(
            parent=self.window, title='另存排障摘要', defaultextension='.md', filetypes=(('Markdown', '*.md'),),
        )
        if path:
            code = self.preview.save(Path(path))
            self.detail.set('已另存核验通过的摘要。' if code == 'saved' else f'未保存，请检查路径或更换新文件名（{code}）。')

    def audit(self) -> None:
        from tkinter import filedialog
        path = filedialog.askopenfilename(parent=self.window, title='复验摘要', filetypes=(('Markdown', '*.md'),))
        if path:
            self.run(Path(path))

    def close(self) -> None:
        self.preview.close()
        if self.window.winfo_exists():
            self.window.destroy()


class ReplyWindow:
    """Plain-text input only. Editing immediately revokes any previous verdict."""

    def __init__(self, parent: tk.Toplevel, preview: BriefPreview, dispatcher: MainThreadDispatcher):
        import tkinter as tk
        from tkinter import ttk

        self.preview = preview
        self.dispatcher = dispatcher
        self.result: ReplyCheck | None = None
        window = self.window = tk.Toplevel(parent)
        window.title('TraceVeil · 核对回复')
        fit_window(window, (770, 480), (560, 370))
        window.transient(parent)
        window.protocol('WM_DELETE_WINDOW', self.close)
        window.bind('<Escape>', lambda _: self.close())
        window.bind('<Destroy>', lambda e: preview.cancel_reply() if e.widget is window else None, add='+')
        top = ttk.Frame(window, padding=(16, 12, 16, 4))
        top.pack(fill='x')
        ttk.Label(top, text='核对回复中的事实', font=('Microsoft YaHei UI', 14, 'bold')).pack(side='left')
        self.examples = ()
        if preview.demo_status in (504, 200):
            self.correct_btn = ttk.Button(top, text='填入正确示例', command=lambda: self._example(True))
            self.wrong_btn = ttk.Button(top, text='填入错行示例', command=lambda: self._example(False))
            self.examples = self.correct_btn, self.wrong_btn
            for button in self.examples:
                button.pack(side='right', padx=(4, 0))
        baseline = '当前预览' if preview.payload else '刚才复验的文件快照'
        ttk.Label(window, text=f'手动粘贴收到的 Markdown 表格。将按原文和{baseline}核对。'
                  '回复只在本机处理，不进入分享文件。', wraplength=525, justify='left',
                  padding=(16, 5)).pack(fill='x')
        actions = ttk.Frame(window, padding=(16, 8, 16, 14))
        actions.pack(fill='x', side='bottom')
        self.check_btn = ttk.Button(actions, text='核对表格', command=self.check)
        self.check_btn.pack(side='left')
        ttk.Button(actions, text='清空回复', command=lambda: self.replace('')).pack(side='left', padx=6)
        ttk.Button(actions, text='关闭', command=self.close).pack(side='right')
        self.message = tk.StringVar(window)
        self.detail = tk.StringVar(window)
        results = ttk.Frame(window, padding=(16, 2))
        results.pack(fill='x', side='bottom')
        self.status = ttk.Label(results, textvariable=self.message, font=('Microsoft YaHei UI', 10, 'bold'),
                                wraplength=514, justify='left')
        self.status.pack(fill='x')
        ttk.Label(results, textvariable=self.detail, wraplength=512, justify='left').pack(fill='x')
        body = ttk.Frame(window, padding=(16, 8))
        body.pack(fill='both', expand=True)
        scroll = ttk.Scrollbar(body)
        scroll.pack(side='right', fill='y')
        self.text = tk.Text(body, wrap='char', background='#f2f6f7', foreground='#142f38', relief='flat',
                            padx=12, pady=10, font=('Consolas', 11), spacing3=3, exportselection=False,
                            undo=False, yscrollcommand=scroll.set)
        self.text.pack(fill='both', expand=True)
        scroll.configure(command=self.text.yview)
        self.text.tag_configure('issue', background='#ffe9d5', foreground='#6d2c07')
        self.text.tag_configure('issue_cell', background='#913b15', foreground='#ffffff', underline=True)
        self.text.bind('<<Modified>>', self._edited)
        self._reset()
        self.text.focus_set()

    def _example(self, correct: bool) -> None:
        if self.preview.demo_status == 504:
            event, line, pos = 'TimeoutError', 42 if correct else 88, 1
        else:
            event, line, pos = 'RetryOK', 88 if correct else 42, 2
        self.replace('| HTTP | Event | Line | Requests | Evidence |\n| --- | --- | --- | --- | --- |\n'
                     f'| {self.preview.demo_status} | {event} | {line} | 1 | S1#{pos}->S2#{pos} |\n', demo=True)

    def replace(self, content: str, *, demo: bool = False) -> None:
        self.text.delete('1.0', 'end')
        self.text.insert('1.0', content)
        self._reset(demo=demo)

    def _edited(self, event: tk.Event) -> None:
        if self.text.edit_modified():
            self._reset()

    def _reset(self, *, demo: bool = False) -> None:
        self.preview.cancel_reply()
        self.result = None
        self.text.edit_modified(False)
        self.text.tag_remove('issue', '1.0', 'end')
        self.text.tag_remove('issue_cell', '1.0', 'end')
        filled = self.text.compare('end-1c', '>', '1.0')
        self.check_btn.configure(state='normal' if filled else 'disabled')
        for button in self.examples:
            button.configure(state='normal' if demo or not filled else 'disabled')
        self.status.configure(foreground='#304c64')
        self.message.set('内容尚未核对' if filled else '等待回复表格')
        self.detail.set('只核对分组、数量和引用，不判断根因或建议。请使用“请对方按表回复”中的表头。')

    def check(self) -> None:
        if self.text.edit_modified():
            self._reset()
        self.result = None
        self.text.tag_remove('issue', '1.0', 'end')
        self.text.tag_remove('issue_cell', '1.0', 'end')
        # Never trim an oversized paste into an apparently valid prefix.
        if self.text.compare('end-1c', '>', f'1.0+{MAX_REPLY_BYTES}c'):
            reply = b'\xff'
        else:
            try:
                reply = self.text.get('1.0', 'end-1c').encode('utf-8')
            except UnicodeError:
                reply = b'\xff'
        self.check_btn.configure(state='disabled')
        self.status.configure(foreground='#304c64')
        self.message.set('正在复验摘要与表格…')
        self.detail.set('')
        if self.preview.start_reply(reply, self.dispatcher, self._finish) is None:
            self.message.set('摘要已过期，请先重新核验。')

    def _finish(self, result: ReplyCheck) -> None:
        if self.text.edit_modified():
            self._reset()
            return
        self.result = result
        self.check_btn.configure(state='normal')
        label = {'pass': '表内事实吻合', 'review': '需要复核', 'fail': '核验拦截', 'error': '输入错误'}[result.status]
        if result.reply_line:
            start = f'{result.reply_line}.0'
            self.text.tag_add('issue', start, f'{start} lineend')
            row = self.text.get(start, f'{start} lineend')
            focus = start
            for left, right in reply_cell_spans(row, result.reply_columns):
                begin, end = f'{start}+{left}c', f'{start}+{right}c'
                self.text.tag_add('issue_cell', begin, end)
                if focus == start:
                    focus = begin
            self.text.see(focus)
            label += f'  ·  回复第 {result.reply_line} 行'
        if result.brief_reference:
            label += f'  ·  {result.brief_reference}'
        if result.status is SectionStatus.PASS:
            label += f'  ·  {result.groups} 组，{result.checked} 条引用'
        self.status.configure(foreground='#096555' if result.status is SectionStatus.PASS else '#994014')
        self.message.set(label)
        self.detail.set(result.guidance)

    def close(self) -> None:
        self.preview.cancel_reply()
        self.result = None
        if self.window.winfo_exists():
            self.window.destroy()
