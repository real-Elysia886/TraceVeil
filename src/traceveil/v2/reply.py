"""Verify only tabulated claims against a locally re-audited handoff.

No execution, rendering or serialization of recipient-controlled content.
The exact brief must pass its own checks before we derive any evidence.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass
import re
from typing import Any

from .brief import MAX_ANSWERS, _heading, _parse_row, _valid_name, audit_brief, brief_guidance
from .contracts import IssueRef, LocalDiagnosticQuery, QueryKind, SectionStatus, Source
from .http_layout import DEFAULT_HTTP_LAYOUT, HTTPLayout
from .query_guidance import at_source

MAX_REPLY_BYTES = 64 * 1024
_MAX_LINES = 512
_MAX_ROW = 8192
_HEADERS = {
    True: ('HTTP', 'Event', 'Line', 'Requests', 'Evidence'),
    False: ('Module', 'Occurrences', 'Evidence'),
}
_POS = r'S[1-5]#[1-9][0-9]{0,6}'
_SINGLE = re.compile(_POS)
_LINK = re.compile(rf'({_POS})[ \t]*(?:->|→)[ \t]*({_POS})')
_NUMBER = re.compile(r'[1-9][0-9]{0,9}')

_GUIDANCE = {
    'reply_verified': '表格中的分组、数量和引用全部吻合。仅核对表内事实，根因和处理建议仍需人工判断。',
    'brief_not_verified': '先核对原文、查询、语言、表格要求与发出的摘要，摘要未通过时不判断回复。',
    'reply_unreadable': '请提供 UTF-8 文本，最大 64 KiB，最多 512 行。',
    'reply_table_expected': '没有识别到唯一的事实表。请按摘要中的表头返回一个 Markdown 表格。',
    'reply_unknown_format': '请核对列数和正整数。可用反引号包住单个值。多条引用请逐条标注。每行含空白最多 8192 个字符。',
    'reply_unverified_text': '表内事实吻合。表格以外的内容没有核验，需要人工复核。',
    'reply_status_mismatch': '回复的 HTTP 状态码与本次排障问题不同。',
    'reply_duplicate_group': '一个分组被拆成了多行。请合并该组并逐条保留引用。',
    'reply_duplicate_reference': '同一条引用在回复中出现了多次。请检查是否重复统计。',
    'reply_unknown_reference': '所引位置或请求与应用的组合没有出现在已核验摘要中。',
    'reply_fact_mismatch': '引用位置存在，但所填内容与摘要中这条引用对应的事实不符。',
    'reply_count_mismatch': '组内数量不符。HTTP 数不同的请求位置，缺包数异常出现的次数。',
    'reply_missing_reference': '至少一条已核验的证据未被引用，请检查重试或重复异常。',
    'reply_limit': '回复的行数或引用数超出事实表上限，请核对是否有重复或额外证据。',
}


_GUIDANCE_EN = {
    'reply_verified': 'Groups, counts and citations match. Review any proposed cause or remedy separately.',
    'brief_not_verified': 'Check the original records, query, language, table option and sent brief before the reply.',
    'reply_unreadable': 'Use UTF-8 text of at most 64 KiB and 512 lines.',
    'reply_table_expected': 'Provide exactly one Markdown table with the header requested in the brief.',
    'reply_unknown_format': 'Check columns and positive integers. Use backticks around one value or citation at a time. Limit each row to 8192 characters including whitespace.',
    'reply_unverified_text': 'The table matches. Review the extra text separately.',
    'reply_status_mismatch': 'The HTTP status differs from the query.',
    'reply_duplicate_group': 'Merge duplicate groups into one row each and keep every citation.',
    'reply_duplicate_reference': 'This citation appears more than once. Check for double counting.',
    'reply_unknown_reference': 'This position or request-to-application pair is absent from the verified brief.',
    'reply_fact_mismatch': 'The citation exists, but the reported facts differ from the cited row in the brief.',
    'reply_count_mismatch': 'Count distinct request positions per HTTP group or exceptions per import name.',
    'reply_missing_reference': 'A verified citation is missing. Check for retries or repeated exceptions.',
    'reply_limit': 'Too many rows or references. Check for duplicate or extra evidence.',
}


@dataclass(frozen=True, slots=True)
class ReplyCheck:
    """Only fixed codes, bounded counts and positions from trusted evidence."""
    status: SectionStatus
    reason: str
    expected: int = 0
    checked: int = 0
    groups: int = 0
    reply_line: int | None = None
    brief_reference: str | None = None
    brief_issue: str | None = None
    source_issue: IssueRef | None = None
    brief_conflict: IssueRef | None = None
    reply_columns: tuple[str, ...] = ()

    @property
    def exit_code(self) -> int:
        return {SectionStatus.PASS: 0, SectionStatus.FAIL: 1, SectionStatus.ERROR: 2,
                SectionStatus.REVIEW: 3}[self.status]

    @property
    def guidance(self) -> str:
        return self._guidance('zh')

    def _guidance(self, lang: str) -> str:
        en = lang == 'en'
        if self.source_issue is not None:
            message = 'Brief unverified. The reply was not checked. ' if en else '摘要未通过，尚未核对回复。'
            if self.brief_conflict:
                conflict = brief_guidance(self.brief_conflict, lang=lang)
                message += at_source(self.brief_conflict, conflict, lang=lang)
                message += ' The source is also incomplete. ' if en else '原文另有缺口。'
            return message + at_source(self.source_issue, brief_guidance(self.source_issue, lang=lang), lang=lang)
        message = (_GUIDANCE_EN if en else _GUIDANCE)[self.reason]
        if self.reply_columns:
            columns = (', ' if en else '、').join(self.reply_columns)
            return (f'Check {columns}. ' if en else f'请核对 {columns} 列。') + message
        return message

    def to_public_dict(self, *, lang: str = 'zh') -> dict[str, Any]:
        return {
            'format': 'traceveil-reply-report-v1', 'scope': 'cited_table_facts_only',
            'status': str(self.status), 'exit_code': self.exit_code, 'reason': self.reason,
            'brief_verified': self.reason != 'brief_not_verified', 'brief_issue': self.brief_issue,
            'source_issue': self.source_issue.to_public_dict() if self.source_issue else None,
            **({'brief_conflict': self.brief_conflict.to_public_dict()} if self.brief_conflict else {}),
            'table_verified': self.reason in ('reply_verified', 'reply_unverified_text'),
            'root_cause_verified': False, 'recommendations_verified': False,
            'expected_references': self.expected, 'checked_references': self.checked,
            'checked_groups': self.groups, 'reply_line': self.reply_line, 'brief_reference': self.brief_reference,
            **({'reply_columns': list(self.reply_columns)} if self.reply_columns else {}),
            'next_step': self._guidance(lang),
        }


def _cells(line: str) -> tuple[str, ...]:
    text = line.strip(' \t')
    if not text.startswith('|') or not text.endswith('|') or len(line) > _MAX_ROW or text.count('|') > 6:
        return ()
    return tuple(c.strip(' \t') for c in text[1:-1].split('|'))


def reply_cell_spans(line: str, columns: tuple[str, ...]) -> tuple[tuple[int, int], ...]:
    """Locate cells within the current local row without retaining reply text."""
    if not columns:
        return ()
    count = len(_cells(line))
    header = _HEADERS[count == 5]
    if count != len(header):
        return ()
    bars = [match.start() for match in re.finditer(r'\|', line)]
    spans = []
    for index, column in enumerate(header):
        if column in columns:
            start, end = bars[index] + 1, bars[index + 1]
            raw = line[start:end]
            if raw.strip(' \t'):
                start += len(raw) - len(raw.lstrip(' \t'))
                end -= len(raw) - len(raw.rstrip(' \t'))
            spans.append((start, max(start + 1, end)))
    return tuple(spans)


def _unwrap(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] == '`' and '`' not in value[1:-1]:
        return value[1:-1]
    return value


def _reference(value: str, http: bool) -> str | None:
    value = _unwrap(value.strip(' \t'))
    if not http:
        return value if _SINGLE.fullmatch(value) else None
    match = _LINK.fullmatch(value)
    return '->'.join(match.groups()) if match else None


def _read_verified_rows(brief: bytes, query: LocalDiagnosticQuery, lang: str,
                        ask_table: bool) -> dict[str, tuple[str, int]]:
    """Precondition: audit_brief passed on these exact immutable bytes."""
    text = brief.decode('utf-8')
    header = _heading(query, lang, ask_table)
    facts = {}
    for raw in text[len(header):-1].split('\n'):
        row = _parse_row(raw, query.kind is QueryKind.HTTP_STATUS)
        if row is None:
            return {}
        ref = f'S{row.source}#{row.record}'
        if row.app_source:
            ref += f'->S{row.app_source}#{row.app_record}'
        facts[ref] = row.name, row.line
    return facts


def check_reply(sources: Sequence[Source], brief_bytes: bytes, reply_bytes: bytes,
                query: LocalDiagnosticQuery, *, lang: str = 'zh', allowed_events: Collection[str] = (),
                layout: HTTPLayout = DEFAULT_HTTP_LAYOUT, ask_table: bool = False) -> ReplyCheck:
    """Accept a bijection between references and verified answers, grouped and counted correctly."""
    return check_reply_from_reader(sources, brief_bytes, lambda: reply_bytes, query, lang=lang,
                                   allowed_events=allowed_events, layout=layout, ask_table=ask_table)


def check_reply_from_reader(sources: Sequence[Source], brief_bytes: bytes, read_reply: Callable[[], bytes],
                            query: LocalDiagnosticQuery, *, lang: str = 'zh', allowed_events: Collection[str] = (),
                            layout: HTTPLayout = DEFAULT_HTTP_LAYOUT, ask_table: bool = False) -> ReplyCheck:
    """Only open the reply (including stdin) once its original-backed brief is trusted."""
    baseline = audit_brief(sources, brief_bytes, query, lang=lang, allowed_events=allowed_events,
                           layout=layout, ask_table=ask_table)
    if baseline.status is not SectionStatus.PASS:
        return ReplyCheck(baseline.status, 'brief_not_verified',
                          brief_issue=baseline.issue.code if baseline.issue else None,
                          source_issue=baseline.source_gap or baseline.issue,
                          brief_conflict=baseline.issue if baseline.source_gap else None)
    facts = _read_verified_rows(brief_bytes, query, lang, ask_table)
    if not facts or len(facts) != baseline.answer_count:
        return ReplyCheck(SectionStatus.ERROR, 'brief_not_verified', brief_issue='brief_evidence_conflict')
    seen: set[str] = set()
    groups: set[tuple[str, int]] = set()

    def result(reason: str, line: int | None = None, ref: str | None = None,
               *, status: SectionStatus = SectionStatus.FAIL, columns: tuple[str, ...] = ()) -> ReplyCheck:
        return ReplyCheck(status, reason, len(facts), len(seen), len(groups), line, ref, reply_columns=columns)

    reply_bytes = read_reply()
    if type(reply_bytes) is not bytes or len(reply_bytes) > MAX_REPLY_BYTES:
        return result('reply_unreadable', status=SectionStatus.ERROR)
    try:
        text = reply_bytes.decode('utf-8-sig').replace('\r\n', '\n')
    except UnicodeError:
        return result('reply_unreadable', status=SectionStatus.ERROR)
    lines = text.split('\n')
    if lines[-1] == '':
        lines.pop()
    if len(lines) > _MAX_LINES or '\r' in text or '\0' in text:
        return result('reply_unreadable', status=SectionStatus.ERROR)
    http = query.kind is QueryKind.HTTP_STATUS
    header = _HEADERS[http]
    starts = [i for i, line in enumerate(lines) if _cells(line) == header]
    if len(starts) != 1 or starts[0] + 1 >= len(lines):
        return result('reply_table_expected', status=SectionStatus.REVIEW)
    start = starts[0]
    rule = _cells(lines[start+1])
    if len(rule) != len(header) or not all(re.fullmatch(r':?-{3,}:?', c) for c in rule):
        return result('reply_unknown_format', start + 2, status=SectionStatus.REVIEW)
    end = start + 2
    while end < len(lines) and lines[end].lstrip(' \t').startswith('|'):
        number = end + 1
        # Unwrap scalar cells here. Evidence is a list and each item owns its quotes.
        cells = _cells(lines[end])
        fields = tuple(_unwrap(c) for c in cells[:-1]) + cells[-1:]
        end += 1
        if len(fields) != len(header):
            return result('reply_unknown_format', number, status=SectionStatus.REVIEW)
        if http:
            code, name, location, count, evidence = fields
            invalid = tuple(label for label, value in (('HTTP', code), ('Line', location)) if not _NUMBER.fullmatch(value))
            if invalid:
                return result('reply_unknown_format', number, status=SectionStatus.REVIEW, columns=invalid)
            if int(code) != query.status_filter:
                return result('reply_status_mismatch', number, columns=('HTTP',))
            key = name, int(location)
        else:
            name, count, evidence = fields
            key = name, 0
        name_label = 'Event' if http else 'Module'
        invalid = tuple(label for label, ok in ((name_label, _valid_name(name)), (header[-2], _NUMBER.fullmatch(count)))
                        if not ok)
        if invalid:
            return result('reply_unknown_format', number, status=SectionStatus.REVIEW, columns=invalid)
        if key in groups:
            return result('reply_duplicate_group', number, columns=('Event', 'Line') if http else ('Module',))
        references = evidence.split(',')
        if len(references) + len(seen) > MAX_ANSWERS:
            return result('reply_limit', number, columns=('Evidence',))
        distinct = set()
        for item in references:
            ref = _reference(item, http)
            if not ref:
                return result('reply_unknown_format', number, status=SectionStatus.REVIEW, columns=('Evidence',))
            if ref not in facts:
                return result('reply_unknown_reference', number, columns=('Evidence',))
            if ref in seen:
                return result('reply_duplicate_reference', number, ref, columns=('Evidence',))
            if facts[ref] != key:
                fact = facts[ref]
                columns = (name_label,) if fact[0] != key[0] else ()
                if http and fact[1] != key[1]:
                    columns += ('Line',)
                return result('reply_fact_mismatch', number, ref, columns=columns)
            seen.add(ref)
            distinct.add(ref.partition('->')[0])
        if len(distinct) != int(count):
            return result('reply_count_mismatch', number, columns=(header[-2],))
        groups.add(key)
    if len(seen) != len(facts):
        return result('reply_missing_reference', ref=next(ref for ref in facts if ref not in seen))
    if any(line.strip(' \t') for line in lines[:start] + lines[end:]):
        return result('reply_unverified_text', status=SectionStatus.REVIEW)
    return result('reply_verified', status=SectionStatus.PASS)
