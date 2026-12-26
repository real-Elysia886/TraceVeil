"""Explain one misjoined HTTP answer and replay a data-free reduction.

The full audit is authoritative. Reduction only runs on aligned request rows,
never trusts a generator's map, and never copies user strings into a fixture.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field, replace
import json
from typing import Any

from .adapter_jsonl import adapt_jsonl_source
from .case504_query import build_comparison_candidates, load_case504
from .contracts import (
    ContractError, ExitCode, InputKind, IssueRef, LocalDiagnosticQuery, QueryKind, SectionStatus, Source,
    validate_source_batch,
)
from .ingest import paste_input, read_sources
from .http_layout import DEFAULT_HTTP_LAYOUT, HTTPLayout
from .query_guidance import HTTP_GAPS, HTTP_ID_GAPS, http_gap_guidance
from .replay import reduce_switch, replay
from .service import AuditOutcome, audit_candidate
from .verify_request import (
    _comparable_candidates, _compute_504_multiset, _extract_cand_row, _extract_orig_row, _pair_count,
)

Position = tuple[int, int]
Pair = tuple[Position, Position]


def _lines(rows: list[dict]) -> str:
    return ''.join(json.dumps(row, separators=(',', ':')) + '\n' for row in rows)


@dataclass(frozen=True, slots=True)
class PairDelta:
    """Disjoint changes. A retained endpoint pair with a new value is counted only once."""
    unchanged: int
    modified: int
    removed: int
    added: int
    first_modified: Pair | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {'unchanged': self.unchanged, 'modified': self.modified, 'removed': self.removed,
                'added': self.added, 'first_modified': self.first_modified}


def _coord(pos: Position) -> str:
    return f'S{pos[0]}#{pos[1]}'


@dataclass(frozen=True, slots=True)
class Diagnosis:
    exit_code: int
    reason: str
    expected_count: int | None = None
    actual_count: int | None = None
    missing: Pair | None = None
    extra: Pair | None = None
    event_changed: bool | None = None
    line_changed: bool | None = None
    replay_bytes: bytes | None = field(default=None, repr=False)
    delta: PairDelta | None = None
    source_issue: IssueRef | None = None
    changed_record: Position | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            'format': 'traceveil-http-diagnosis-v1', 'exit_code': self.exit_code, 'reason': self.reason,
            'expected_answers': self.expected_count, 'candidate_answers': self.actual_count,
            'missing_pair': self.missing, 'extra_pair': self.extra, 'event_changed': self.event_changed,
            'line_changed': self.line_changed, 'replay_available': self.replay_bytes is not None,
            'pair_delta': self.delta.to_public_dict() if self.delta else None,
            'source_issue': self.source_issue.to_public_dict() if self.source_issue else None,
            **({'changed_record': self.changed_record} if self.changed_record else {}),
            'next_step': http_gap_guidance(self.source_issue) if self.source_issue else None,
        }

    def describe(self) -> str:
        if self.source_issue is not None:
            gap = http_gap_guidance(self.source_issue)
            if self.reason in HTTP_GAPS:
                return gap
            return self._describe_pairs() + '原文另有缺口。' + gap
        return self._describe_pairs()

    def _describe_pairs(self) -> str:
        if self.changed_record:
            return f'{_coord(self.changed_record)} 的状态码、事件或代码行与原文不符。请核对该记录。'
        if self.delta and self.delta.modified:
            gateway, app = self.delta.first_modified
            change = ('事件和代码行' if self.event_changed and self.line_changed
                      else '事件' if self.event_changed else '代码行')
            message = f'{_coord(gateway)} 与 {_coord(app)} 仍有关联，但{change}已改变。'
            if self.delta.removed or self.delta.added:
                message += f'另外还少了 {self.delta.removed} 个关联，新增 {self.delta.added} 个。'
            return message + '请分别核对原文和别名映射。'
        if self.reason == 'wrong_pair':
            gateway, expected = self.missing
            _, actual = self.extra
            changed = ('这两条记录的事件和代码行相同，位置不同。' if not self.event_changed and not self.line_changed
                       else '请核对这几条记录的请求标识和别名。')
            return (f'原文命中 {self.expected_count} 条，候选命中 {self.actual_count} 条。'
                    f'请求 {_coord(gateway)} 少了对 {_coord(expected)} 的关联，'
                    f'新增了对 {_coord(actual)} 的关联。{changed}')
        if self.reason == 'different_gateways':
            return (f'请求 {_coord(self.missing[0])} 丢失了一个关联，'
                    f'另一个请求 {_coord(self.extra[0])} 新增了一个关联。请核对两次请求的状态码与别名。')
        return {
            'query_evidence_conflict': '明细与完整核验的计数不一致，未推断具体错联。',
            'missing_answer': '候选丢失了原文中的匹配，请检查缺行或请求别名被拆分的情况。',
            'extra_answer': '候选增加了原文中不存在的匹配，请检查不同请求是否共用了别名。',
            'alignment_unavailable': '无法确认原文与候选逐行对齐，未推断具体错联。',
            'source_incomplete': '原始记录缺少必要字段，未推断具体错联。',
            'pair_limit': '关联数量超出核验预算，请缩小日志范围。',
            'no_pair_difference': '未发现查询答案差异。其他隐私和覆盖检查见完整核验报告。',
            'no_evidence': '未找到查询答案，无法生成错联示例。',
        }[self.reason]


def demo_diagnosis(status: int = 504) -> Diagnosis:
    """The same two sources and swapped candidate as the interactive walkthrough."""
    if type(status) is not int or status not in (200, 504):
        raise ContractError('invalid_status_filter')
    groups = load_case504()
    sources = read_sources([paste_input(_lines(group), declared_kind=InputKind.REQUEST_JSONL) for group in groups])
    changed = build_comparison_candidates(*groups)['swapped_app_alias']
    candidate = [dict(row, source=s, record=r) for s, group in enumerate(changed, 1)
                 for r, row in enumerate(group, 1)]
    return diagnose(sources, _lines(candidate).encode('ascii'), status)


def diagnose(sources: Sequence[Source], candidate: bytes, status: int, *,
             layout: HTTPLayout = DEFAULT_HTTP_LAYOUT) -> Diagnosis:
    """Explain a full-position candidate. A partial or ambiguous mapping gets no replay."""
    sources = validate_source_batch(sources)
    if not sources or any(s.declared_kind is not InputKind.REQUEST_JSONL for s in sources):
        raise ContractError('incompatible_query_fields')
    query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=status)
    if type(layout) is not HTTPLayout:
        raise ContractError('invalid_http_layout')
    scopes = layout.scopes(len(sources))
    outcome = audit_candidate(sources, candidate, query=query, profile='request',
                              config=layout.config, source_scopes=scopes)
    gap = outcome.source_gap
    if gap and outcome.exit_code == ExitCode.REVIEW:
        # Equal counts over a subset cannot establish that all requests were answered.
        return Diagnosis(outcome.exit_code, gap.code, source_issue=gap)
    if gap and (gap.code in HTTP_ID_GAPS or gap.code in ('ambiguous_field_path', 'query_incomplete_event')):
        # A row-level edit can be proven even where the join cannot.
        changed = next((i for i in outcome.report.issues if i.code == 'diagnostic_field_mismatch'), None)
        if changed:
            return Diagnosis(outcome.exit_code, 'diagnostic_changed', source_issue=gap,
                             changed_record=(changed.source, changed.record))
    result = _compare_pairs(sources, status, layout, outcome, allow_replay=gap is None)
    if gap is None:
        return result
    # Preserve independent failures, including candidate edits, without claiming a complete match.
    if result.reason in ('no_pair_difference', 'no_evidence'):
        return Diagnosis(outcome.exit_code, gap.code, source_issue=gap)
    return replace(result, source_issue=gap)


def _compare_pairs(sources: Sequence[Source], status: int, layout: HTTPLayout,
                   outcome: AuditOutcome, *, allow_replay: bool) -> Diagnosis:
    scopes = layout.scopes(len(sources))
    code = outcome.exit_code
    parsed = outcome.parsed_candidate
    if parsed.status is not SectionStatus.PASS or parsed.missing_positions or parsed.unexpected_positions:
        return Diagnosis(code, 'alignment_unavailable')
    original = []
    for source in sources:
        adapted = adapt_jsonl_source(source, config=layout.config, include_field_spans=False)
        if adapted.status is not SectionStatus.PASS:
            return Diagnosis(code, 'source_incomplete')
        scope = scopes.get(source.source_id, 'shared')
        original.extend(_extract_orig_row(rec, scope=scope, config=layout.config) for rec in adapted.records)
    actual = [_extract_cand_row(rec) for rec in parsed.records]
    if (len(original) != len(actual) or {r.pos for r in actual} != {r.pos for r in original}
            or any(row.key is None for row in actual)):
        return Diagnosis(code, 'alignment_unavailable')
    actual = _comparable_candidates(original, actual, status)
    if _pair_count(original, status) + _pair_count(actual, status) > 50_000:
        return Diagnosis(code, 'pair_limit')
    # Aligned positions are unique. Index by the two physical endpoints first,
    # so an edited diagnostic cannot be paired off with a different application.
    expected = {(g, a): (event, line) for g, a, event, line in
                _compute_504_multiset(original, scoped=True, target_status=status)}
    observed = {(g, a): (event, line) for g, a, event, line in
                _compute_504_multiset(actual, scoped=False, target_status=status)}
    counts = len(expected), len(observed)
    common = expected.keys() & observed.keys()
    modified = sorted(p for p in common if expected[p] != observed[p])
    lost = sorted(expected.keys() - observed.keys())
    gained = sorted(observed.keys() - expected.keys())
    delta = PairDelta(len(common) - len(modified), len(modified), len(lost), len(gained),
                      modified[0] if modified else None)
    summary = outcome.report.query_summary or {}
    if (summary.get('matched_count') != delta.unchanged
            or summary.get('missing_match_count') != delta.removed + delta.modified
            or summary.get('extra_match_count') != delta.added + delta.modified):
        return Diagnosis(code, 'query_evidence_conflict')
    if modified:
        at = modified[0]
        event, line = expected[at]
        new_event, new_line = observed[at]
        return Diagnosis(code, 'mixed_changes' if lost or gained else 'diagnostic_changed', *counts,
                         lost[0] if lost else None, gained[0] if gained else None,
                         event != new_event, line != new_line, delta=delta)
    if not lost and not gained:
        return Diagnosis(code, 'no_pair_difference' if expected else 'no_evidence', *counts, delta=delta)
    if not lost or not gained:
        return Diagnosis(code, 'missing_answer' if lost else 'extra_answer', *counts,
                         lost[0] if lost else None, gained[0] if gained else None, delta=delta)
    by_gateway = {}
    for gateway, app in gained:
        by_gateway.setdefault(gateway, app)
    for gateway, app in lost:
        if gateway not in by_gateway:
            continue
        new = by_gateway[gateway]
        event, line = expected[gateway, app]
        new_event, new_line = observed[gateway, new]
        diagnosis = Diagnosis(code, 'wrong_pair', *counts, (gateway, app), (gateway, new),
                              event != new_event, line != new_line, delta=delta)
        if not allow_replay or code != 1 or counts[0] != counts[1]:
            return diagnosis
        before = {row.pos: row for row in original}
        after = {row.pos: row for row in actual}
        # Projection onto an alias-only witness requires all diagnostic columns
        # to agree, including the status of gateways outside the selected pair.
        if any((r.status, r.event, r.diag_line) != (after[p].status, after[p].event, after[p].diag_line)
               for p, r in before.items()):
            return diagnosis
        # A three-row unscoped packet cannot prove a cross-group distinction.
        if len({scopes.get(p[0], 'shared') for p in (gateway, app, new)}) != 1:
            return diagnosis
        synthetic = reduce_switch(before, after, gateway, app, new, status)
        if synthetic and replay(synthetic)['reproduced']:
            return replace(diagnosis, replay_bytes=synthetic)
        return diagnosis
    return Diagnosis(code, 'different_gateways', *counts, lost[0], gained[0], delta=delta)
