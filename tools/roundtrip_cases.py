"""Prospective synthetic handoffs. Facts and outcomes are independent of product output."""
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import json


@dataclass(frozen=True)
class RoundTrip:
    case: str
    sources: tuple[str, ...]
    answers: tuple[str, ...]
    expected: int = 0
    reply: str | None = None
    reason: str = ''
    modules: tuple[str, ...] = ()
    layout: str = ''
    reload: tuple[str, ...] = ()
    edit: tuple[str, str] = ()
    gap: str = ''
    columns: tuple[str, ...] = ()
    line: int | None = None
    language: str = 'zh'
    generate: bool = False


def _records(*rows):
    return ''.join(json.dumps(row, sort_keys=True) + '\r\n' for row in rows)


HTTP = '| HTTP | Event | Line | Requests | Evidence |\n| --- | --- | --- | --- | --- |\n'
MODULE = '| Module | Occurrences | Evidence |\n| --- | --- | --- |\n'


def _five_sources():
    # Service A spans inputs 1, 3 and 5. B's application input comes before its gateway.
    rid = 'quarry-3912'
    request = {'flow.key': rid, 'status': 409}
    app = {'flow': {'key': rid}, 'event': 'ValueError', 'line': 113}
    logs = (_records(request, request, {'flow.key': 'outside-804', 'status': 202, 'msg': 'hidden-quay'}),
            _records(app), _records(app, {'flow.key': rid, 'event': 'ReadTimeout', 'line': 508}),
            _records(request), _records(app))
    layout = json.dumps({'format': 'traceveil-http-layout-v1', 'request_fields': ['flow.key'],
                         'groups': [2, 3, 2, 3, 2]}, sort_keys=True)
    facts = ('| S1#1 | S3#1 | `ValueError` | 113 |', '| S1#1 | S3#2 | `ReadTimeout` | 508 |',
             '| S1#1 | S5#1 | `ValueError` | 113 |', '| S1#2 | S3#1 | `ValueError` | 113 |',
             '| S1#2 | S3#2 | `ReadTimeout` | 508 |', '| S1#2 | S5#1 | `ValueError` | 113 |',
             '| S4#1 | S2#1 | `ValueError` | 113 |')
    row = '| 409 | ValueError | 113 | 3 | S4#1->S2#1, S1#2->S3#1, S1#1->S5#1, S1#1->S3#1, S1#2->S5#1 |\n'
    other = '| 409 | ReadTimeout | 508 | 2 | S1#2->S3#2, S1#1->S3#2 |\n'
    valid = HTTP + row + other
    sample = RoundTrip('five-sources', logs, facts, layout=layout)
    yield sample
    for name, value in (
        ('plain', valid), ('reverse', HTTP + other + row),
        ('inline', valid.replace('ReadTimeout', '`ReadTimeout`').replace('S1#2->S3#2', '`S1#2 → S3#2`')),
        ('aligned', '\ufeff' + valid.replace('---', ':---:').replace('->', ' → ').replace('\n', '\r\n')),
    ):
        yield replace(sample, case='five-' + name, reply=value, reason='reply_verified', language='en')
    for name, before, after, reason, cols, at in (
        ('other-service', 'S4#1->S2#1', 'S4#1->S5#1', 'unknown_reference', ('Evidence',), 3),
        ('echo', 'S1#2->S5#1', 'S1#1->S5#1', 'duplicate_reference', ('Evidence',), 3),
        ('lost-retry', ', S1#2->S5#1', '', 'missing_reference', (), None),
        ('count-links', '| 3 |', '| 5 |', 'count_mismatch', ('Requests',), 3),
        ('event-line', 'ReadTimeout | 508', 'OtherPrivateEvent | 770', 'fact_mismatch', ('Event', 'Line'), 4),
        ('other-query', '| 409 | ReadTimeout', '| 410 | ReadTimeout', 'status_mismatch', ('HTTP',), 4),
    ):
        yield replace(sample, case='five-' + name, expected=1, reply=valid.replace(before, after),
                      reason='reply_' + reason, columns=cols, line=at)
    for name, extra in (('notes', 'hidden-quay\n'), ('fence', '```\n')):
        yield replace(sample, case='five-' + name, expected=3, reply=valid + extra, reason='reply_unverified_text')
    yield replace(sample, case='two-tables', expected=3, reply=valid + valid, reason='reply_table_expected')
    yield replace(sample, case='no-table', expected=3, reply='hidden-quay', reason='reply_table_expected')
    yield replace(sample, case='line-cap', expected=2, reply='\n' * 509 + valid, reason='reply_unreadable')
    yield replace(sample, case='byte-cap', expected=2, reply=valid + '海' * 22000, reason='reply_unreadable')
    missing = (logs[0].replace('outside-804', '[removed]'), *logs[1:])
    yield replace(sample, case='gap-generate', expected=3, generate=True, sources=missing, gap='S1#3')
    for name, edit in (
        ('clean', ()), ('known-line', ('| 508 |', '| 501 |')),
        ('wrong-scope', ('S4#1 | S2#1', 'S4#1 | S5#1')),
        ('self-link', ('S1#1 | S3#1', 'S1#1 | S1#1')),
        ('repeat-link', ('S1#2 | S5#1', 'S1#2 | S3#1')),
        ('bad-row', ('| 508 |', '| unknown |')),
    ):
        for check_reply in (False, True):
            suffix = '-reply' if check_reply else '-audit'
            yield replace(sample, case='gap-' + name + suffix, expected=1 if edit else 3, reload=missing,
                          gap='S1#3', edit=edit, reply=valid if check_reply else None,
                          reason='brief_not_verified' if check_reply else '')
    yield replace(sample, case='intact-scope', expected=1, edit=('S4#1 | S2#1', 'S4#1 | S5#1'))
    yield replace(sample, case='known-scope-gap', expected=1, gap='S4#1',
                  reload=(*logs[:3], logs[3].replace(rid, '[removed]'), logs[4]),
                  edit=('S4#1 | S2#1', 'S4#1 | S5#1'))


def _typed():
    # A numeric and a text key with the same printed digits are distinct.
    logs = (_records({'req': 874, 'status': 409}, {'req': '874', 'status': 409}),
            _records({'req': '874', 'event': 'KeyError', 'line': 69},
                     {'req': 874, 'event': 'KeyError', 'line': 69},
                     {'req': 'spare-829', 'event': 'OK', 'line': 801}))
    facts = ('| S1#1 | S2#2 | `KeyError` | 69 |', '| S1#2 | S2#1 | `KeyError` | 69 |')
    valid = HTTP + '| 409 | KeyError | 69 | 2 | S1#1->S2#2, S1#2->S2#1 |\n'
    sample = RoundTrip('typed-valid', logs, facts, reply=valid, reason='reply_verified')
    yield sample
    for name, data, rc, reason in (
        ('swapped', valid.replace('S2#2, S1#2->S2#1', 'S2#1, S1#2->S2#2'), 1, 'unknown_reference'),
        ('inline-each', valid.replace('S1#1->S2#2, S1#2->S2#1', '`S1#1->S2#2`, `S1#2->S2#1`'), 0, 'verified'),
        ('boundary-lines', '\n' * 509 + valid, 0, 'verified'),
        ('boundary-row', valid.rstrip().ljust(len(HTTP) + 8192), 0, 'verified'),
        ('oversize-row', valid.rstrip().ljust(len(HTTP) + 8193), 3, 'unknown_format'),
        ('oversize-cell', valid.replace('69', '6' * 8193), 3, 'unknown_format'),
        ('whole-list-code', valid.replace('S1#1->S2#2, S1#2->S2#1', '`S1#1->S2#2, S1#2->S2#1`'), 3, 'unknown_format'),
    ):
        yield replace(sample, case='typed-' + name, reply=data, expected=rc, reason='reply_' + reason)
    for name, edit, rc in (
        ('unchanged', (), 3), ('mixed-types', ('S1#1 | S2#2', 'S1#1 | S2#1'), 1),
        ('bad-citation', ('S1#2 | S2#1', 'S1#2 | S2#0'), 1),
    ):
        yield replace(sample, case='typed-gap-' + name, reload=(logs[0], logs[1].replace('spare-829', 'none')),
                      gap='S2#3', edit=edit, expected=rc, reason='brief_not_verified')
    # The changed ID is unavailable. The new link is plausible and cannot be disproved by value alone.
    yield replace(sample, case='typed-unknown-id', reload=(logs[0].replace('"req": 874', '"req": null'), logs[1]),
                  gap='S1#1', edit=('S1#1 | S2#2', 'S1#1 | S2#1'), expected=3, reason='brief_not_verified')


def _imports():
    first = ('Traceback (most recent call last):\n  File "/vault-lab/码.py", line 17, in load\n'
             '    import amberkit.render as paint\nModuleNotFoundError: No module named \'amberkit.render\'\n')
    second = first.replace('amberkit.render', 'textgrid').replace('ModuleNotFoundError:', 'builtins.ModuleNotFoundError:')
    chain = first + '\nThe above exception was the direct cause of the following exception:\n\n' + second
    sources = (chain.replace('\n', '\r\n'), first.replace('\n', '\r'))
    facts = ('| S1#4 | `amberkit.render` |', '| S1#11 | `textgrid` |', '| S2#4 | `amberkit.render` |')
    valid = MODULE + '| textgrid | 1 | S1#11 |\n| `amberkit.render` | 2 | `S2#4`, `S1#4` |\n'
    sample = RoundTrip('cause-chain', sources, facts, modules=('textgrid', 'amberkit.render'))
    yield sample
    for name, reply, code, reason in (
        ('quoted', valid, 0, 'verified'), ('bom', '\ufeff' + valid.replace('\n', '\r\n'), 0, 'verified'),
        ('missing-name', valid.replace('amberkit.render', 'amberkit'), 1, 'fact_mismatch'),
        ('other-source', valid.replace('S1#11', 'S2#11'), 1, 'unknown_reference'),
        ('count', valid.replace('| 2 |', '| 1 |'), 1, 'count_mismatch'),
        ('prose', 'hidden-quay\n' + valid, 3, 'unverified_text'),
        ('duplicate', valid.replace('S1#4', 'S2#4'), 1, 'duplicate_reference'),
        ('whole-list-code', valid.replace('`S2#4`, `S1#4`', '`S2#4, S1#4`'), 3, 'unknown_format'),
    ):
        yield replace(sample, case='module-' + name, reply=reply, expected=code, reason='reply_' + reason)
    yield replace(sample, case='module-no-consent', modules=('amberkit.render',), expected=3,
                  generate=True, gap='S1#11')
    yield replace(sample, case='module-unavailable', reload=(sources[0].replace('textgrid', 'unknownlib'), sources[1]),
                  expected=3, reply=valid, reason='brief_not_verified', gap='S1#11')
    yield replace(sample, case='module-edit', expected=1, edit=('S2#4', 'S2#3'), reply=valid,
                  reason='brief_not_verified')


def scenarios():
    yield from _five_sources()
    yield from _typed()
    yield from _imports()


def frozen(cases):
    data = [asdict(item) for item in cases]
    return json.dumps(data, sort_keys=True, ensure_ascii=True, separators=(',', ':')).encode('ascii')


def fingerprint(cases):
    return sha256(frozen(cases)).hexdigest()
