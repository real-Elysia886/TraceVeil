"""Fixed synthetic acceptance cases. No product imports or generated ground truth."""
from dataclasses import dataclass
import json


@dataclass(frozen=True)
class Case:
    name: str
    sources: tuple[str, ...]
    operation: str
    expected: int
    # A known-good ID can be substituted only to prepare the pre-existing file.
    restore: str | None = None
    alias: str | None = None
    layout: str = ''
    modules: tuple[str, ...] = ()
    answer: tuple[str, ...] = ()
    reply: str = ''


_HTTP = '| HTTP | Event | Line | Requests | Evidence |\n| --- | --- | --- | --- | --- |\n'
_MODULE = '| Module | Occurrences | Evidence |\n| --- | --- | --- |\n'
_TRACE = ('Traceback (most recent call last):\n  File "/local/script.py", line 31, in start\n'
          "    import requests\nModuleNotFoundError: No module named 'requests'\n")
_CONNECTOR = '\nThe above exception was the direct cause of the following exception:\n\n'


def _rows(*items):
    return ''.join(json.dumps(row) + '\n' for row in items)


def cases():
    """Return hand-labelled probes for the public CLI, including valid near misses."""
    for name, rid in (('dash', '-'), ('space', ' \t\u3000'), ('removed', ' [REMOVED] '),
                      ('redacted', '[Redacted]'), ('nil', '00000000-0000-0000-0000-000000000000'),
                      ('na', 'N/A'), ('null', 'Null'), ('none', 'NONE')):
        logs = (_rows({'req': rid, 'status': 503}),
                _rows({'req': rid, 'event': 'ReadTimeout', 'line': 63}))
        for op in ('prepare', 'disclose', 'brief', 'audit-brief', 'audit-reply'):
            yield Case(f'{name}-{op}', logs, op, 3, restore=rid,
                       reply=_HTTP + '| 503 | ReadTimeout | 63 | 1 | S1#1->S2#1 |\n')
    clean = (_rows({'req': 'local-identifier', 'status': 503}),
             _rows({'req': 'local-identifier', 'event': 'ReadTimeout', 'line': 63}))
    for name, alias in (('dash', '-'), ('space', '\t '), ('removed', '[removed]'), ('valid', 'anon-redacted-2')):
        for op in ('audit-prepare', 'audit-disclose'):
            yield Case(f'alias-{name}-{op}', clean, op, 0 if name == 'valid' else 1, alias=alias)
    typed = (_rows({'req': 0, 'status': 503}, {'req': '0', 'status': 503}, {'req': 'x-', 'status': 200}),
             _rows({'req': '0', 'event': 'HTTPError', 'line': 83}, {'req': 0, 'event': 'ReadTimeout', 'line': 51},
                   {'req': 'x-', 'event': 'OK', 'line': 89}))
    answers = ('| S1#1 | S2#2 | `ReadTimeout` | 51 |', '| S1#2 | S2#1 | `HTTPError` | 83 |')
    for op in ('prepare', 'brief', 'disclose'):
        yield Case('typed-zero-' + op, typed, op, 0, answer=answers)
    yield Case('typed-zero-swapped', typed, 'audit-reply', 1,
               reply=_HTTP + '| 503 | ReadTimeout | 51 | 1 | S1#1->S2#1 |\n| 503 | HTTPError | 83 | 1 | S1#2->S2#2 |\n')
    grouped = (_rows({'trace': {'id': 'near-none'}, 'status': 503}),
               _rows({'trace.id': 'near-none', 'event': 'ReadTimeout', 'line': 51}),
               _rows({'trace.id': 'near-none', 'status': 503}),
               _rows(*[{'trace': {'id': 'near-none'}, 'event': 'HTTPError', 'line': 83}] * 2))
    layout = '{"format":"traceveil-http-layout-v1","request_fields":["trace.id"],"groups":[1,1,2,2]}'
    yield Case('retry-isolation', grouped, 'brief', 0, layout=layout,
               answer=('| S1#1 | S2#1 | `ReadTimeout` | 51 |', '| S3#1 | S4#1 | `HTTPError` | 83 |',
                       '| S3#1 | S4#2 | `HTTPError` | 83 |'))
    ok = ('| 503 | HTTPError | 83 | 1 | S3#1->S4#2, S3#1->S4#1 |\n'
          '| 503 | ReadTimeout | 51 | 1 | S1#1->S2#1 |\n')
    for name, code, rows in (
        ('reorder', 0, ok), ('markup', 0, ok.replace('S3#1->S4#2', '`S3#1 → S4#2`')),
        ('retry-loss', 1, ok.replace(', S3#1->S4#1', '')), ('inflated', 1, ok.replace('83 | 1', '83 | 2')),
        ('wrong-group', 1, ok.replace('S3#1->S4#2', 'S1#1->S4#2')), ('prose', 3, ok + '\nGuess.\n'),
        ('double', 3, ok + _HTTP + ok), ('unknown', 3, ok.replace('S3#1', 'R3#1')),
    ):
        yield Case('group-' + name, grouped, 'audit-reply', code, layout=layout, reply=_HTTP + rows)
    masked = tuple(s.replace('near-none', '-') for s in grouped[:2]) + grouped[2:]
    yield Case('partial-group', masked, 'brief', 3, layout=layout)
    chain = (_TRACE + _CONNECTOR + _TRACE.replace('requests', 'yaml'), _TRACE)
    both = ('requests', 'yaml')
    yield Case('chain-denied', chain, 'brief', 3, modules=('requests',))
    yield Case('chain-approved', chain, 'brief', 0, modules=both,
               answer=('| S1#4 | `requests` |', '| S1#11 | `yaml` |', '| S2#4 | `requests` |'))
    table = _MODULE + '| yaml | 1 | S1#11 |\n| requests | 2 | S2#4, S1#4 |\n'
    for name, code, reply in (
        ('ordering', 0, table), ('bom-crlf', 0, '\ufeff' + table.replace('\n', '\r\n')),
        ('quoted', 0, table.replace('S1#4', '`S1#4`').replace('requests', '`requests`')),
        ('swapped', 1, table.replace('S1#11', 'S1#4').replace('S2#4, S1#4', 'S2#4, S1#11')),
        ('repeat', 1, table.replace('S2#4', 'S1#4')), ('guess', 3, table + 'pip install example\n'),
        ('unreadable', 2, table + '\0'),
    ):
        yield Case('chain-' + name, chain, 'audit-reply', code, modules=both, reply=reply)
