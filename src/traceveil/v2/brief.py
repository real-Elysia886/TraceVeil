"""Offline, question-specific Markdown handoffs with original-backed readback.

A brief contains answers, never interpolated log messages or user prompts.
The verifier parses every byte, reconstructs joins without the disclosure
planner, and scans the approved cells against the complete original sources.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Sequence
from dataclasses import dataclass, field, replace
import re
from typing import Any

from .adapter_traceback import parse_python_traceback
from .contracts import (
    ContractError, InputKind, IssueRef, LocalDiagnosticQuery, QueryKind, SectionStatus, Source,
    parse_json_object, validate_source_batch,
)
from .detect_entities import is_request_identifier
from .disclosure import plan_request_disclosure
from .http_layout import DEFAULT_HTTP_LAYOUT, HTTPLayout
from .project import _authorized_modules
from .query_guidance import HTTP_GAPS, MODULE_GAP, at_source
from .verify_privacy import verify_brief_values
from .verify_traceback import scan_original_traceback

MAX_ANSWERS = 100
MAX_BRIEF_BYTES = 64 * 1024
MAX_NAME = 96
DEFAULT_EVENTS = frozenset({
    'TimeoutError', 'ConnectionError', 'ConnectionRefusedError', 'ConnectionResetError',
    'ConnectionAbortedError', 'BrokenPipeError', 'ReadTimeout', 'ConnectTimeout',
    'GatewayTimeout', 'RequestTimeout', 'HTTPError', 'PermissionError', 'KeyError',
    'IndexError', 'TypeError', 'ValueError', 'RuntimeError', 'OSError', 'FileNotFoundError',
    'AttributeError', 'LookupError', 'AssertionError', 'ImportError', 'ModuleNotFoundError',
    'DatabaseError', 'OperationalError', 'IntegrityError', 'RetryOK', 'OK',
})
_MODULE_ERRORS = {'ModuleNotFoundError', 'builtins.ModuleNotFoundError'}
_NAME = r'[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*'
_POS = r'S([1-5])#([1-9][0-9]{0,6})'
_HTTP_ROW = re.compile(rf'\| {_POS} \| {_POS} \| `({_NAME})` \| ([1-9][0-9]{{0,9}}) \|')
_MODULE_ROW = re.compile(rf'\| {_POS} \| `({_NAME})` \|')

# No source-controlled prose. Names are separately authorized, bounded and
# enclosed in code spans. Positions refer to physical input lines, not offsets
# in the shared document. The fixed headings bind the query and locale.
_TEMPLATES = {
    ('zh', QueryKind.HTTP_STATUS): (
        '## HTTP {status} 排障摘要\n\n'
        '请按记录位置说明每次请求关联的事件与代码行。区分已知事实和待验证的原因，建议下一步检查。\n\n'
        '位置 `S1#2` 表示第 1 份输入的第 2 行。重复请求和多个匹配分别列出。\n\n'
        '| 请求记录 | 应用记录 | 事件 | 代码行 |\n| --- | --- | --- | ---: |\n'
    ),
    ('en', QueryKind.HTTP_STATUS): (
        '## HTTP {status} diagnostic brief\n\n'
        'Cite the event and code line for each request. Separate observations from possible causes and suggest the next check.\n\n'
        '`S1#2` means line 2 of input 1. Retries and multiple matches appear separately.\n\n'
        '| Request | Application | Event | Code line |\n| --- | --- | --- | ---: |\n'
    ),
    ('zh', QueryKind.MISSING_MODULE): (
        '## Python 缺包排查 · ModuleNotFoundError\n\n'
        '请按异常位置列出缺失模块，建议如何检查解释器和环境。仅凭导入名无法确定安装包名。\n\n'
        '位置 `S1#2` 表示第 1 份输入的第 2 行。仅列出已授权的缺包信息。\n\n'
        '| 异常位置 | 导入名 |\n| --- | --- |\n'
    ),
    ('en', QueryKind.MISSING_MODULE): (
        '## Python import failure · ModuleNotFoundError\n\n'
        'Cite each missing module and suggest interpreter and environment checks. An import name alone cannot identify the distribution.\n\n'
        '`S1#2` means line 2 of input 1. Only authorized missing imports are shown.\n\n'
        '| Exception | Import name |\n| --- | --- |\n'
    ),
}


# Keep the ordinary handoff byte-compatible. A table request replaces the
# open-ended question, and adds no example claims a recipient could mistake
# for observations. This prompt never includes local field names or raw text.
_TABLE_INSTRUCTIONS = {
    ('zh', QueryKind.HTTP_STATUS): (
        '请只返回一个 Markdown 表格。按事件和代码行分组，每组一行。'
        'HTTP 填本次状态码。Requests 填组内不同请求位置的数量。'
        'Evidence 逐条列出 请求位置->应用位置，使用英文逗号分隔，保留全部重试。'
        '不要附加解释或推测。请使用以下表头。\n\n'
        '| HTTP | Event | Line | Requests | Evidence |\n| --- | --- | --- | --- | --- |'
    ),
    ('en', QueryKind.HTTP_STATUS): (
        'Return only a Markdown table. Group by event and code line. In each row give the HTTP status, '
        'count distinct request positions in Requests and list every request->application pair in Evidence. '
        'Separate pairs with commas and include retries. Use this header.\n\n'
        '| HTTP | Event | Line | Requests | Evidence |\n| --- | --- | --- | --- | --- |'
    ),
    ('zh', QueryKind.MISSING_MODULE): (
        '请只返回一个 Markdown 表格。每个导入名一行，Occurrences 填该名称的异常次数。'
        'Evidence 逐条列出对应的异常位置，使用英文逗号分隔。不要猜测安装包名。请使用以下表头。\n\n'
        '| Module | Occurrences | Evidence |\n| --- | --- | --- |'
    ),
    ('en', QueryKind.MISSING_MODULE): (
        'Return only a Markdown table with one row per import name. Count the exceptions in Occurrences. '
        'List all cited positions in Evidence separated by commas. Do not infer a package name. Use this header.\n\n'
        '| Module | Occurrences | Evidence |\n| --- | --- | --- |'
    ),
}


def _heading(query: LocalDiagnosticQuery, lang: str, ask_table: bool) -> str:
    if type(ask_table) is not bool:
        raise ContractError('invalid_brief_query')
    original = _TEMPLATES[lang, query.kind].format(status=query.status_filter)
    if not ask_table:
        return original
    title, _, body = original.split('\n\n', 2)
    return '\n\n'.join((title, _TABLE_INSTRUCTIONS[lang, query.kind], body))


@dataclass(frozen=True, slots=True)
class _Row:
    source: int
    record: int
    name: str = field(repr=False)
    app_source: int = 0
    app_record: int = 0
    line: int = 0

    def render(self) -> str:
        if self.app_source:
            return (f'| S{self.source}#{self.record} | S{self.app_source}#{self.app_record} '
                    f'| `{self.name}` | {self.line} |\n')
        return f'| S{self.source}#{self.record} | `{self.name}` |\n'

    def position(self) -> tuple[int, ...]:
        return self.source, self.record, self.app_source, self.app_record


_NEXT_STEPS = {
    'brief_module_not_approved': MODULE_GAP,
    'brief_incomplete_traceback': '请重新加载完整的 Python 堆栈，保留异常链。',
    'brief_line_out_of_range': '请核对原始应用记录中的代码行号。',
    'invalid_brief_size': '请提供最多 64 KiB 的 UTF-8 摘要。',
    'invalid_utf8': '请使用 UTF-8 编码的原始摘要。',
    'brief_event_not_approved': '请检查对应事件。仅当它是可公开的标识符时，才可用 --allow-event 明确授权。',
    **{code.replace('query_', 'brief_'): message for code, message in HTTP_GAPS.items()},
    'brief_invalid_binding': '无法独立核对字段值，请检查请求标识、状态码、事件名与行号的类型。',
    'brief_answer_limit': '摘要最多列出 100 个答案。请缩小故障时间范围，同时保留关联双方和重试。',
    'brief_envelope_mismatch': '请检查查询、语言、表格要求和文件内容，保留原始 UTF-8 编码和 LF 换行。',
    'brief_answer_mismatch': '该位置的关联、顺序或诊断内容已变化，请从原文重新生成。',
    'brief_invalid_rows': '摘要的答案行格式、数量或顺序有误，或同一关联重复出现。请核对发出的原始文件。',
    'brief_link_conflict': '关联与来源分组或已知请求 ID 不符，或引用了同一条记录。请核对文件顺序和关联双方。',
    'brief_diagnostic_changed': '摘要引用的状态码、事件或代码行与仍能核对的原文不符。',
    'brief_answer_count_mismatch': '答案条数发生变化，请检查丢失的重试或新增内容。',
    'query_evidence_missing': '没有找到完整答案，请检查状态码、请求标识和应用记录，或核对缺包异常。',
    'incompatible_query_fields': 'HTTP 查询需要请求 JSONL，缺包查询需要 Python 堆栈。请检查所有输入类型。',
    'invalid_module_allowlist': '请逐个填写允许分享的模块名，仅支持 ASCII 标识符和点分名称。',
    'brief_unsupported_policy': '无法安全沿用当前会话中的手动遮盖或其他策略。请使用完整核验流程。',
    'invalid_http_layout': '请重新选择有效的字段配置，或明确恢复默认字段。不会自动改用另一份配置。',
    'http_layout_read_error': '无法读取字段配置，请选择可读的本地 JSON 文件。',
    'http_group_count_mismatch': '分组数须与输入文件数一致。请按原文顺序为每份输入指定一个组号。',
    'invalid_http_groups': '请按文件顺序填写组号，每一项使用 1 至 5 的整数。',
    'ambiguous_http_layout': '字段路径有重复或相互包含，请为每个字段选择独立路径。',
    'brief_invalid_input': '请先修正输入、查询条件或标题，再重新核验。',
    'brief_stale': '输入或策略已变化，请关闭此窗口，重新生成摘要。',
    'source_read_error': '无法读取所选文件，请确认文件存在且可读。',
}


_STEPS_EN = {
    'brief_module_not_approved': 'Check the exception. Approve each full public import name and keep private ones local.',
    'brief_event_not_approved': 'Check the event name. Use --allow-event only if this exact name is safe to share.',
    'brief_placeholder_request_id': 'A placeholder cannot link records. Reload the original request IDs locally.',
    'missing_request_id': 'Check the field name and input order. Reload the record with its original request ID.',
    'empty_request_id': 'The request ID is empty. Reload a record that retains the original ID.',
    'unsupported_request_id_type': 'Select the original nonempty string or integer request ID without converting it.',
    'ambiguous_request_id': 'Multiple ID fields match. Choose one request field in the layout.',
    'ambiguous_field_path': 'A dotted key and a nested path both match. Resolve the ambiguous mapping locally.',
    'brief_unmatched_request': 'No application record matches this request. Check the files, ID types and groups.',
    'brief_incomplete_event': 'Load the application record with both its event name and code line.',
    'brief_invalid_binding': 'Check the types of request IDs, status codes, event names and code lines.',
    'brief_answer_limit': 'A brief holds up to 100 answers. Narrow the time range and retain both sides and all retries.',
    'brief_envelope_mismatch': 'Check the query, language and table option. Retain the exact UTF-8 content and LF endings.',
    'brief_answer_mismatch': 'A link, position or fact differs. Regenerate the brief from the original records.',
    'brief_invalid_rows': 'Check the original brief for invalid, duplicated or out-of-order answer rows.',
    'brief_link_conflict': 'Check source order, groups and request IDs. A record cannot link to itself.',
    'brief_diagnostic_changed': 'The status, event or code line conflicts with evidence still present in the original.',
    'brief_answer_count_mismatch': 'The answer count changed. Check for missing retries or extra rows.',
    'query_evidence_missing': 'No complete answer. Check the status, request IDs and application records or the exception.',
    'incompatible_query_fields': 'Use request JSONL for HTTP or Python tracebacks for missing imports.',
    'invalid_module_allowlist': 'Enter public import names individually using ASCII identifiers separated by dots.',
    'brief_unsupported_policy': 'The active policy cannot be applied to a brief. Run the full check.',
    'invalid_http_layout': 'Choose a valid field layout or explicitly restore the default layout.',
    'http_layout_read_error': 'Choose a readable local JSON field layout.',
    'http_group_count_mismatch': 'Provide one group number per input in the original file order.',
    'invalid_http_groups': 'Use integer group numbers from 1 to 5 in file order.',
    'ambiguous_http_layout': 'Choose distinct field paths without overlaps.',
    'brief_invalid_input': 'Check the inputs and query before trying again.',
    'brief_stale': 'The input or policy changed. Close this window and regenerate the brief.',
    'source_read_error': 'Check that the selected file exists and is readable.',
    'brief_incomplete_traceback': 'Reload the complete Python traceback, including chained exceptions.',
    'brief_line_out_of_range': 'Check the application code line in the original record.',
    'invalid_brief_size': 'Use a UTF-8 brief of at most 64 KiB.',
    'invalid_utf8': 'Use the original UTF-8 brief.',
}


def brief_guidance(issue: IssueRef, *, lang: str = 'zh') -> str:
    if lang == 'en':
        if issue.section == 'privacy':
            return 'Privacy checks are incomplete or found a protected value. Review locally before sharing.'
        return _STEPS_EN.get(issue.code, 'Check the input format, field layout and query locally before sharing.')
    if issue.section == 'privacy':
        return '摘要与受保护值冲突或隐私证据不足，请在本地检查敏感字段，暂勿分享。'
    return _NEXT_STEPS.get(issue.code, '请核对来源格式、字段和查询范围，无法确认时不要分享。')


@dataclass(frozen=True, slots=True)
class BriefResult:
    status: SectionStatus
    issue: IssueRef | None = None
    answer_count: int = 0
    byte_length: int = 0
    payload_bytes: bytes | None = field(default=None, repr=False)
    source_gap: IssueRef | None = None

    @property
    def guidance(self) -> str | None:
        return self._guidance('zh')

    def _guidance(self, lang: str) -> str | None:
        if not self.issue:
            return None
        message = brief_guidance(self.issue, lang=lang)
        if self.source_gap:
            join = ' The source is also incomplete. ' if lang == 'en' else '原文另有缺口。'
            return (at_source(self.issue, message, lang=lang) + join
                    + at_source(self.source_gap, brief_guidance(self.source_gap, lang=lang), lang=lang))
        return message

    @property
    def exit_code(self) -> int:
        return {SectionStatus.PASS: 0, SectionStatus.FAIL: 1, SectionStatus.ERROR: 2,
                SectionStatus.REVIEW: 3}[self.status]

    def to_public_dict(self, *, lang: str = 'zh') -> dict[str, Any]:
        issues = [i for i in (self.issue, self.source_gap) if i]
        return {
            'format': 'traceveil-brief-report-v1', 'status': str(self.status), 'exit_code': self.exit_code,
            'answer_count': self.answer_count, 'byte_length': self.byte_length,
            'reason_codes': [i.code for i in issues] or ['brief_verified'],
            'issues': [i.to_public_dict() for i in issues],
            'next_step': self._guidance(lang),
        }


def _stop(code: str, status: SectionStatus = SectionStatus.REVIEW, *,
          source: int | None = None, record: int | None = None) -> BriefResult:
    return BriefResult(status, IssueRef(code, 'coverage', str(status), source, record))


def _valid_name(name: str) -> bool:
    return type(name) is str and 1 <= len(name) <= MAX_NAME and re.fullmatch(_NAME, name) is not None


def _options(sources: Sequence[Source], query: LocalDiagnosticQuery, lang: str,
             allowed_events: Collection[str], layout: HTTPLayout,
             ask_table: bool) -> tuple[tuple[Source, ...], frozenset[str], str]:
    sources = validate_source_batch(sources)
    if (not sources or not isinstance(query, LocalDiagnosticQuery) or type(lang) is not str
            or (lang, query.kind) not in _TEMPLATES):
        raise ContractError('invalid_brief_query')
    if type(layout) is not HTTPLayout:
        raise ContractError('invalid_http_layout')
    if type(allowed_events) not in (list, tuple, set, frozenset) or any(
        not _valid_name(name) for name in allowed_events
    ):
        raise ContractError('invalid_event_allowlist')
    if query.kind is QueryKind.HTTP_STATUS:
        kind = InputKind.REQUEST_JSONL
        layout.scopes(len(sources))
        approved = DEFAULT_EVENTS.union(allowed_events)
    else:
        kind = InputKind.PYTHON_TRACEBACK
        if layout != DEFAULT_HTTP_LAYOUT:
            raise ContractError('incompatible_query_fields')
        if allowed_events or not query.allowed_modules or not all(_valid_name(n) for n in query.allowed_modules):
            raise ContractError('invalid_module_allowlist')
        approved = query.allowed_modules
    if any(s.declared_kind is not kind for s in sources):
        raise ContractError('incompatible_query_fields')
    return sources, approved, _heading(query, lang, ask_table)


def _generate_rows(sources: Sequence[Source], query: LocalDiagnosticQuery, layout: HTTPLayout) -> list[_Row] | BriefResult:
    if query.kind is QueryKind.HTTP_STATUS:
        plan = plan_request_disclosure(sources, target_status=query.status_filter,
                                       max_correlation_pairs=2 * MAX_ANSWERS, **layout.options(len(sources)))
        if plan.status is not SectionStatus.PASS:
            if 'correlation_pair_limit_exceeded' in plan.reason_codes:
                return _stop('brief_answer_limit')
            issue = plan.issues[0]
            if issue.code in HTTP_GAPS:
                return _stop(issue.code.replace('query_', 'brief_'), source=issue.source, record=issue.record)
            return BriefResult(plan.status, issue)
        return [_Row(*gateway, event, *app, line) for gateway, app, event, line in plan.answers]
    rows = []
    for source in sources:
        parsed = parse_python_traceback(source)
        if parsed.status is not SectionStatus.PASS:
            return BriefResult(parsed.status, parsed.issues[0])
        names, issue = _authorized_modules(parsed, query)
        if issue is not None:
            return _stop('brief_module_not_approved', source=source.source_id, record=issue.line)
        for exc in parsed.exceptions:
            if exc.exception_type in _MODULE_ERRORS:
                rows.append(_Row(source.source_id, exc.line_number_in_source, names[exc.record]))
                if len(rows) > MAX_ANSWERS:
                    return _stop('brief_answer_limit')
    return rows


@dataclass(frozen=True, slots=True)
class _HTTPTruth:
    rows: list[_Row] = field(repr=False)
    identifiers: list[tuple[int, int, str | int]] = field(repr=False)


_ABSENT = object()


def _lookup(document: dict, path: str):
    """Read a literal key or follow the full path. Two resolutions are ambiguous."""
    literal = document.get(path, _ABSENT)
    if '.' not in path:
        return literal
    node = document
    for component in path.split('.'):
        if type(node) is not dict or component not in node:
            return literal
        node = node[component]
    if literal is not _ABSENT:
        raise ContractError('ambiguous_field_path')
    return node


def _http_truth(sources: Sequence[Source], status: int, layout: HTTPLayout) -> _HTTPTruth | BriefResult:
    """Read physical byte lines anew. No adapter, disclosure plan, alias map or projected fields."""
    gateways = []
    apps = defaultdict(list)
    incomplete = {}
    identifiers = []
    cfg = layout.config
    for source in sources:
        sid = source.source_id
        group = layout.groups[sid-1] if layout.groups else 1
        if not source.raw_bytes:
            return _stop('no_records', source=sid)
        for index, raw in enumerate(source.raw_bytes.splitlines(), 1):
            try:
                document = parse_json_object(raw.decode('utf-8'))
            except ContractError as error:
                return _stop(error.code, SectionStatus.ERROR, source=sid, record=index)
            try:
                requests = [_lookup(document, name) for name in cfg.request_fields]
                ids = [v for v in requests if v is not _ABSENT]
                value = _lookup(document, cfg.status_field)
                event = _lookup(document, cfg.event_field)
                line = _lookup(document, cfg.line_field)
            except ContractError as error:
                return _stop(error.code, source=sid, record=index)
            if len(ids) != 1:
                return _stop('ambiguous_request_id' if ids else 'missing_request_id', source=sid, record=index)
            rid = ids[0]
            if rid is None or rid == '':
                return _stop('empty_request_id', source=sid, record=index)
            if type(rid) not in (int, str):
                return _stop('unsupported_request_id_type', source=sid, record=index)
            if not is_request_identifier(rid):
                return _stop('brief_placeholder_request_id', source=sid, record=index)
            if (value is not _ABSENT and (type(value) is not int or value < 1)
                    or event is not _ABSENT and (type(event) is not str or not event)
                    or line is not _ABSENT and (type(line) is not int or line < 1)):
                return _stop('brief_invalid_binding', source=sid, record=index)
            key = group, type(rid), rid
            pos = (sid, index)
            identifiers.append((sid, index, rid))
            if value == status:
                gateways.append((pos, key))
            if event is not _ABSENT and line is not _ABSENT:
                apps[key].append((pos, event, line))
            elif event is not _ABSENT or line is not _ABSENT:
                incomplete.setdefault(key, pos)
    expected = []
    for gateway, key in gateways:
        if key in incomplete:
            return _stop('brief_incomplete_event', source=incomplete[key][0], record=incomplete[key][1])
        before = len(expected)
        for app, name, line in apps.get(key, ()):
            if app != gateway:
                expected.append(_Row(*gateway, name, *app, line))
                if len(expected) > MAX_ANSWERS:
                    return _stop('brief_answer_limit')
        if len(expected) == before:
            return _stop('brief_unmatched_request', source=gateway[0], record=gateway[1])
    return _HTTPTruth(expected, identifiers)


def _module_truth(sources: Sequence[Source], names: frozenset[str]) -> list[_Row] | BriefResult:
    rows = []
    for source in sources:
        # The adapter enforces unsupported line and frame expansion boundaries.
        parsed = parse_python_traceback(source)
        if parsed.status is not SectionStatus.PASS:
            return BriefResult(parsed.status, parsed.issues[0])
        scan = scan_original_traceback(source)
        if scan.incomplete or scan.dangling_connector or scan.invalid_number_line is not None:
            return _stop('brief_incomplete_traceback', source=source.source_id)
        for exc in scan.exceptions:
            if exc.exception_type in _MODULE_ERRORS:
                name = exc.missing_module
                if name not in names:
                    return _stop('brief_module_not_approved', source=source.source_id, record=exc.line)
                rows.append(_Row(source.source_id, exc.line, name))
                if len(rows) > MAX_ANSWERS:
                    return _stop('brief_answer_limit')
    return rows


def _check_rows(rows: list[_Row], approved: frozenset[str]) -> BriefResult | None:
    if not rows:
        return _stop('query_evidence_missing')
    for row in rows:
        if row.name not in approved:
            return _stop('brief_event_not_approved', source=row.app_source, record=row.app_record)
        if row.line > 2_147_483_647:
            return _stop('brief_line_out_of_range', source=row.app_source, record=row.app_record)
    return None


def _parse_row(line: str, http: bool) -> _Row | None:
    if len(line) > 200:
        return None
    match = (_HTTP_ROW if http else _MODULE_ROW).fullmatch(line)
    if not match:
        return None
    if http:
        a, b, c, d, event, code_line = match.groups()
        return _Row(int(a), int(b), event, int(c), int(d), int(code_line))
    source, record, name = match.groups()
    return _Row(int(source), int(record), name)


def _known_identifier(document: dict, fields: tuple[str, ...]) -> str | int | None:
    """A missing or ambiguous binding gives no evidence for or against a link."""
    try:
        ids = [v for path in fields if (v := _lookup(document, path)) is not _ABSENT]
    except ContractError:
        return None
    return ids[0] if len(ids) == 1 and is_request_identifier(ids[0]) else None


def _check_available_fields(sources: Sequence[Source], lines: list[str], status: int,
                            layout: HTTPLayout, gap: BriefResult) -> BriefResult:
    """Disprove only independent contradictions. Never certify a partial set of evidence."""
    cfg = layout.config
    scopes = layout.scopes(len(sources))
    claims = defaultdict(list)
    links = []
    invalid = not 1 <= len(lines) <= MAX_ANSWERS
    previous = None
    for raw in lines[:MAX_ANSWERS]:
        row = _parse_row(raw, True)
        if row is None or not _valid_name(row.name) or row.line > 2_147_483_647:
            invalid = True
            continue
        # A brief lists each pair once in original order, even for identical retries.
        position = row.position()
        if previous is not None and position <= previous:
            invalid = True
        previous = position
        gateway, app = position[:2], position[2:]
        links.append((gateway, app))
        claims[gateway].append((cfg.status_field, status))
        claims[app].extend(((cfg.event_field, row.name), (cfg.line_field, row.line)))

    # Do not echo positions supplied only by the candidate. Keep identifiers
    # local and only for cited records (at most 200). An unreadable source
    # still takes precedence, even when it follows the first gap.
    identifiers = {}
    changed = None
    for source in sources:
        sid = source.source_id
        for index, raw in enumerate(source.raw_bytes.splitlines(), 1):
            try:
                document = parse_json_object(raw.decode('utf-8'))
            except ContractError as error:
                return _stop(error.code, SectionStatus.ERROR, source=sid, record=index)
            pos = sid, index
            if pos not in claims:
                continue
            identifiers[pos] = _known_identifier(document, cfg.request_fields)
            for path, expected in claims[pos]:
                try:
                    value = _lookup(document, path)
                except ContractError:
                    continue
                if type(value) is not type(expected) or (value < 1 if type(value) is int else not value):
                    continue
                if value != expected and changed is None:
                    changed = IssueRef('brief_diagnostic_changed', 'utility', 'fail', sid, index, index)
    if invalid:
        changed = IssueRef('brief_invalid_rows', 'utility', 'fail')
    if changed is None:
        for gateway, app in links:
            left, right = identifiers.get(gateway), identifiers.get(app)
            # Both group numbers must be known. A missing source or a shorter
            # log is insufficient on its own to conclude that a claim is false.
            cross_group = (gateway[0] in scopes and app[0] in scopes
                           and scopes[gateway[0]] != scopes[app[0]])
            mismatch = (left is not None and right is not None
                        and (type(left) is not type(right) or left != right))
            if gateway == app or cross_group or mismatch:
                confirmed = gateway if gateway in identifiers else app if app in identifiers else ()
                changed = IssueRef('brief_link_conflict', 'utility', 'fail', *confirmed)
                break
    if changed is None:
        return gap
    return BriefResult(SectionStatus.FAIL, changed, source_gap=gap.issue)


def audit_brief(sources: Sequence[Source], candidate_bytes: bytes, query: LocalDiagnosticQuery, *,
                lang: str = 'zh', allowed_events: Collection[str] = (),
                layout: HTTPLayout = DEFAULT_HTTP_LAYOUT, ask_table: bool = False) -> BriefResult:
    """Rebuild every answer from the original inputs. Never return candidate data."""
    sources, approved, heading = _options(sources, query, lang, allowed_events, layout, ask_table)
    if type(candidate_bytes) is not bytes or len(candidate_bytes) > MAX_BRIEF_BYTES:
        return _stop('invalid_brief_size', SectionStatus.ERROR)
    try:
        text = candidate_bytes.decode('utf-8')
    except UnicodeError:
        return _stop('invalid_utf8', SectionStatus.ERROR)
    if not text.startswith(heading) or not text.endswith('\n'):
        return _stop('brief_envelope_mismatch', SectionStatus.FAIL)
    http = query.kind is QueryKind.HTTP_STATUS
    truth = _http_truth(sources, query.status_filter, layout) if http else _module_truth(sources, approved)
    lines = text[len(heading):-1].split('\n')
    if isinstance(truth, BriefResult):
        if http and truth.status is SectionStatus.REVIEW and truth.issue.code != 'brief_answer_limit':
            return _check_available_fields(sources, lines, query.status_filter, layout, truth)
        return truth
    expected = truth.rows if http else truth
    blocked = _check_rows(expected, approved)
    if blocked:
        return blocked
    if len(lines) != len(expected):
        return _stop('brief_answer_count_mismatch', SectionStatus.FAIL)
    names = []
    for raw, wanted in zip(lines, expected, strict=True):
        row = _parse_row(raw, http)
        if row != wanted:
            return _stop('brief_answer_mismatch', SectionStatus.FAIL, source=wanted.source, record=wanted.record)
        names.append(row.name)
    numbers = {query.status_filter, *(row.line for row in expected)} if http else set()
    issues = verify_brief_values(sources, text, names, allowed_modules=query.allowed_modules,
                                 diagnostic_numbers=numbers, request_bindings=truth.identifiers if http else ())
    if issues:
        failure = next((issue for issue in issues if issue.severity == 'fail'), None)
        return BriefResult(SectionStatus.FAIL if failure else SectionStatus.REVIEW, failure or issues[0])
    return BriefResult(SectionStatus.PASS, answer_count=len(expected), byte_length=len(candidate_bytes))


def prepare_brief(sources: Sequence[Source], query: LocalDiagnosticQuery, *,
                  lang: str = 'zh', allowed_events: Collection[str] = (),
                  layout: HTTPLayout = DEFAULT_HTTP_LAYOUT, ask_table: bool = False) -> BriefResult:
    """Expose the immutable bytes only after full independent verification."""
    sources, approved, heading = _options(sources, query, lang, allowed_events, layout, ask_table)
    rows = _generate_rows(sources, query, layout)
    if isinstance(rows, BriefResult):
        return rows
    blocked = _check_rows(rows, approved)
    if blocked:
        return blocked
    body = ''.join(row.render() for row in sorted(rows, key=_Row.position))
    payload = (heading + body).encode('utf-8')
    result = audit_brief(sources, payload, query, lang=lang, allowed_events=allowed_events,
                         layout=layout, ask_table=ask_table)
    return replace(result, payload_bytes=payload) if result.status is SectionStatus.PASS else result
