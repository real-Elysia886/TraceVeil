"""Fixed local recovery messages for evidence missing from the original inputs."""

from __future__ import annotations

from .contracts import IssueRef


HTTP_ID_GAPS = {
    'query_placeholder_request_id': '请求 ID 是占位符，无法判断两条记录是否属于同一请求。请在本机加载保留真实请求 ID 的日志，再重新核验。',
    'missing_request_id': '原文缺少请求 ID。请核对字段名和输入顺序，重新加载带有真实请求 ID 的记录。',
    'empty_request_id': '原文中的请求 ID 为空。请重新加载保留真实请求 ID 的记录。',
    'unsupported_request_id_type': '原文中的请求 ID 应为非空字符串或整数。请核对字段和类型，保留原始值。',
    'ambiguous_request_id': '同一行有多个请求 ID 字段。请在字段配置中指定唯一的关联字段。',
}
HTTP_GAPS = {
    **HTTP_ID_GAPS,
    'ambiguous_field_path': '同一字段同时有点分键和嵌套值。请核对原始字段与配置，消除歧义。',
    'query_unmatched_request': '目标请求缺少同组的应用记录。请补齐日志，核对请求 ID 的值、类型和分组。',
    'query_incomplete_event': '应用记录缺少事件名或代码行。请在原文中补齐两项，再重新核验。',
}
MODULE_GAP = '请核对缺包异常原文，逐个授权可公开的完整模块名。私有模块请保留在本机。'


def at_source(issue: IssueRef, message: str, *, lang: str = 'zh') -> str:
    """Use a physical input line, never a code line or a recipient-supplied reference."""
    if issue.source is None:
        return message
    line = issue.line or issue.record
    location = f'S{issue.source}#{line}' if line else f'S{issue.source}'
    return f'{location} - {message}' if lang == 'en' else f'{location} · {message}'


def http_gap_guidance(issue: IssueRef) -> str:
    return at_source(issue, HTTP_GAPS[issue.code])
