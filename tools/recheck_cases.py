"""Synthetic cases fixed before measurement. No product import or output as a fact source."""
from dataclasses import dataclass
import json


@dataclass(frozen=True)
class Check:
    name: str
    op: str
    expected: int
    original: tuple[str, ...]
    reloaded: tuple[str, ...] = ()
    gap: tuple[int, int] = ()
    edit: bool = False
    layout: str = ''
    modules: tuple[str, ...] = ()
    answers: tuple[str, ...] = ()
    reply: str = ''
    lang: str = 'zh'


_HEADER = '| HTTP | Event | Line | Requests | Evidence |\n| --- | --- | --- | --- | --- |\n'
_MODULE = '| Module | Occurrences | Evidence |\n| --- | --- | --- |\n'


def _log(*rows):
    return ''.join(json.dumps(r, sort_keys=True) + '\r\n' for r in rows)


def rechecks():
    """Compare a previously saved handoff with a new local copy of its sources."""
    good = ({'req': 'west-opaque-01', 'status': 429}, {'req': 'west-opaque-02', 'status': 429},
            {'req': 'west-opaque-01', 'event': 'TimeoutError', 'line': 128},
            {'req': 'west-opaque-02', 'event': 'ReadTimeout', 'line': 317})
    clean = (_log(*good[:2]), _log(*good[2:]))
    right = _HEADER + '| 429 | TimeoutError | 128 | 1 | S1#1->S2#1 |\n| 429 | ReadTimeout | 317 | 1 | S1#2->S2#2 |\n'
    # The two locations have different roles. A missing ID cannot establish a new link,
    # nor can it explain editing a code line that is still present in the original.
    for variant, replace_id, slot in (
        ('null', {'req': None}, 3), ('empty', {'req': ''}, 1), ('missing', {}, 3),
        ('bool', {'req': False}, 1), ('two-ids', {'req': 'other-opaque', 'request_id': 'west-opaque-01'}, 3),
        ('marker', {'req': ' [removed] '}, 1),
    ):
        data = [dict(x) for x in good]
        del data[slot]['req']
        data[slot].update(replace_id)
        reloaded = (_log(*data[:2]), _log(*data[2:]))
        for op in ('full', 'explain', 'disclose', 'brief', 'reply'):
            for edit in (False, True):
                yield Check(f'gap-{variant}-{op}-' + ('edit' if edit else 'unchanged'), op, 1 if edit else 3,
                            clean, reloaded, (1 if slot == 1 else 2, 2), edit, reply=right if op == 'reply' else '')
    for op in ('full', 'explain', 'disclose', 'brief', 'reply'):
        for edit in (False, True):
            yield Check('intact-' + op + ('-edit' if edit else '-original'), op, int(edit), clean,
                        edit=edit, reply=right if op == 'reply' else '')


def controls():
    """Manually enumerated answers for retries, grouping and chained exceptions."""
    layout = json.dumps({'format': 'traceveil-http-layout-v1', 'request_fields': ['trace.uid'],
                         'groups': [2, 1, 2, 1]}, sort_keys=True)
    sources = (_log({'trace.uid': 'res-314', 'status': 429}, {'trace': {'uid': 'res-314'}, 'status': 429}),
               _log({'trace.uid': 'res-314', 'event': 'ReadTimeout', 'line': 317}),
               _log({'trace': {'uid': 'res-314'}, 'event': 'ReadTimeout', 'line': 317},
                    {'trace.uid': 'res-314', 'event': 'ReadTimeout', 'line': 317},
                    {'trace.uid': 'res-314', 'event': 'ConnectionError', 'line': 129}),
               _log({'trace': {'uid': 'res-314'}, 'status': 429}))
    expected = ('| S1#1 | S3#1 | `ReadTimeout` | 317 |', '| S1#1 | S3#2 | `ReadTimeout` | 317 |',
                '| S1#1 | S3#3 | `ConnectionError` | 129 |', '| S1#2 | S3#1 | `ReadTimeout` | 317 |',
                '| S1#2 | S3#2 | `ReadTimeout` | 317 |', '| S1#2 | S3#3 | `ConnectionError` | 129 |',
                '| S4#1 | S2#1 | `ReadTimeout` | 317 |')
    left = '| 429 | `ReadTimeout` | 317 | 3 | S4#1->S2#1, S1#2->S3#2, S1#2->S3#1, S1#1->S3#1, S1#1->S3#2 |\n'
    right = '| 429 | ConnectionError | 129 | 2 | S1#2->S3#3, S1#1->S3#3 |\n'
    for op in ('brief', 'full', 'disclose', 'explain'):
        yield Check('group-' + op, op, 0, sources, layout=layout, answers=expected)
    for name, rc, table in (
        ('ordered', 0, left + right), ('reverse', 0, right + left),
        ('aligned', 0, (right + left).replace('->', ' → ').replace('S4#1 → S2#1', '`S4#1 → S2#1`')),
        ('cross', 1, (left + right).replace('S4#1->S2#1', 'S1#1->S2#1').replace('S1#1->S3#2', 'S4#1->S3#2')),
        ('wrong-count', 1, left.replace('| 3 |', '| 5 |') + right),
        ('missing-retry', 1, left.replace(', S1#1->S3#1', '') + right),
        ('duplicate', 1, left.replace('S1#2->S3#1', 'S1#2->S3#2') + right),
        ('free-text', 3, left + right + '\nThanks.\n'), ('empty', 1, ''),
    ):
        yield Check('group-reply-' + name, 'reply', rc, sources, layout=layout, answers=expected,
                    reply=_HEADER.replace('---', ':----:') + table, lang='en')
    first = ('Traceback (most recent call last):\n  File "/private/报错.py", line 7, in launch\n'
             '    import toolshed.sub\nbuiltins.ModuleNotFoundError: No module named \'toolshed.sub\'\n')
    second = first.replace('toolshed.sub', 'tzdata').replace('builtins.', '')
    chain = (first + '\nDuring handling of the above exception, another exception occurred:\n\n' + second,
             second.replace('\n', '\r\n'))
    names = ('toolshed.sub', 'tzdata')
    facts = ('| S1#4 | `toolshed.sub` |', '| S1#11 | `tzdata` |', '| S2#4 | `tzdata` |')
    rows = '| `tzdata` | 2 | `S2#4`, `S1#11` |\n| toolshed.sub | 1 | S1#4 |\n'
    yield Check('chain-private', 'generate', 3, chain, modules=('toolshed.sub',))
    yield Check('chain-parent', 'generate', 3, chain, modules=('toolshed', 'tzdata'))
    yield Check('chain-both', 'brief', 0, chain, modules=names, answers=facts)
    for name, rc, text in (
        ('cited', 0, _MODULE + rows), ('crlf', 0, '\ufeff' + (_MODULE + rows).replace('\n', '\r\n')),
        ('swapped', 1, _MODULE + rows.replace('`S2#4`', 'S1#4').replace('1 | S1#4', '1 | S2#4')),
        ('parent', 1, _MODULE + rows.replace('toolshed.sub', 'toolshed')),
        ('guess', 3, _MODULE + rows + '\nReinstall.\n'), ('bad', 2, _MODULE + rows + '\0'),
    ):
        yield Check('chain-reply-' + name, 'reply', rc, chain, modules=names, answers=facts, reply=text)


def scenarios():
    yield from rechecks()
    yield from controls()
