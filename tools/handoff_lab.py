"""Build a standalone offline walkthrough from the fixed, synthetic TraceVeil examples.

No paths to user logs or external templates are accepted. All verdicts and
downloadable files are computed by the Python tools, never simulated in JS.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from traceveil.v2.brief import audit_brief, prepare_brief
from traceveil.v2.case504_query import build_comparison_candidates, load_case504
from traceveil.v2.contracts import ContractError, InputKind, LocalDiagnosticQuery, QueryKind, parse_json_object
from traceveil.v2.diagnosis import diagnose, replay
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.reply import check_reply
from traceveil.v2.safe_io import write_exclusive_bytes
from tools import handoff_bench as bench
from tools import reply_bench

HERE = Path(__file__).resolve().parent
REPORT = HERE.parent / 'docs/v2/handoff-bench.json'
METHODS = ['blanket', 'per_file', 'shared', 'logveil_default', 'logveil_configured', 'disclose', 'brief']
AUDITED = {'shared', 'logveil_configured', 'disclose', 'brief'}
MODES = {
    'swapped_app_alias': ('wrong_pair', 1), 'uniform_mask': ('extra_answer', 1),
    'per_file_alias': ('missing_answer', 1), 'consistent_alias': ('no_pair_difference', 0),
}
TRUTH = {504: [(1, 1, 'TimeoutError', 42)], 200: [(2, 2, 'RetryOK', 88)]}


def _require(condition: bool) -> None:
    if not condition:
        raise ValueError('lab_evidence_mismatch')


def _number(value: Any) -> bool:
    return type(value) is int and 0 <= value <= 10_000_000


def _json(value: Any) -> str:
    return json.dumps(value, allow_nan=False, sort_keys=True, separators=(',', ':'))


def _benchmark(report: dict[str, Any]) -> dict[str, Any]:
    """Accept only measured rows for this public split. Never copy arbitrary strings into HTML."""
    _require(report['format'] == 'traceveil-handoff-benchmark-v1' and report['synthetic'] is True
             and report['split'] == 'public-dev' and report['logveil'] == {
                 'status': 'measured', 'version': '1.0.0', 'matched_source_revision': bench.LOGVEIL_REVISION,
                 'normalized_python_digest': bench.LOGVEIL_DIGEST, 'configured_rules': bench.LOGVEIL_RULES,
                 'one_process_per_case': True,
             })
    rows = report['cases']
    trials = []
    fixtures = bench.cases()
    _require(len(rows) == len(fixtures) == 8)
    for row, case in zip(rows, fixtures, strict=True):
        total = len(bench.sql_truth(case))
        _require(row['case'] == case.name and row['input_sha256'] == hashlib.sha256(case.input_bytes).hexdigest()
                 and row['expected_answers'] == total and row['http_status'] == case.status
                 and row['input_bytes'] == len(case.input_bytes) and row['distinct_canaries'] == len(case.private)
                 and set(row['results']) == set(METHODS))
        metrics = {}
        for method in METHODS:
            result = row['results'][method]
            _require(result['status'] == 'measured' and type(result['exact']) is bool
                     and result['same_count'] is (result['answer_count'] == total)
                     and (not result['exact'] or result['same_count'])
                     and all(_number(result[k]) for k in ('bytes', 'answer_count', 'residual_values'))
                     and result['residual_values'] <= len(case.private))
            _require(result['data_fields'] is None if method == 'brief' else _number(result['data_fields']))
            _require(('audit_exits' in result) == (method in AUDITED))
            if method in AUDITED:
                exits = result['audit_exits']
                _require({'valid', 'line', 'extra', 'drop'} <= exits.keys() <= {'valid', 'line', 'extra', 'drop', 'pair'}
                         and all(type(n) is int and 0 <= n <= 3 for n in exits.values()))
            metrics[method] = {key: result[key] for key in (
                'exact', 'answer_count', 'residual_values', 'bytes', 'data_fields',
            )}
        trials.append({'name': case.name, 'target': case.status, 'answers': total, 'metrics': metrics})
    summary = bench.summarize(rows, METHODS)
    _require(_json(summary) == _json(report['summary']))
    return {'summary': summary, 'trials': trials, 'revision': bench.LOGVEIL_REVISION}


def _reply_choices(sources, query, brief, lang, position, event, line):
    code = query.status_filter
    other = 3 - position
    good = reply_bench.Claim(code, event, line, 1, ((position, position),))
    wrong = reply_bench.Claim(code, event, 88 if line == 42 else 42, 1, good.pairs)
    swapped = reply_bench.Claim(code, event, line, 1, ((position, other),))
    valid = reply_bench.render((good,))
    variations = {
        'wrong': (reply_bench.render((wrong,)), 1, 'reply_fact_mismatch'),
        'pair': (reply_bench.render((swapped,)), 1, 'reply_unknown_reference'),
        'prose': (valid + b'The database is definitely the cause.\n', 3, 'reply_unverified_text'),
        'valid': (valid, 0, 'reply_verified'),
    }
    choices = {}
    for key, (body, rc, reason) in variations.items():
        result = check_reply(sources, brief, body, query, lang=lang)
        _require(result.exit_code == rc and result.reason == reason and result.expected == 1)
        choices[key] = {'text': body.decode(), 'code': rc, 'reason': reason, 'line': result.reply_line,
                        'reference': result.brief_reference}
    return choices


def _examples(status: int) -> dict[str, Any]:
    gateway, app = load_case504()
    groups = (gateway, app)
    sources = read_sources([paste_input(bench._jsonl(rows).decode('ascii'), declared_kind=InputKind.REQUEST_JSONL)
                            for rows in groups])
    query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=status)
    expected = bench.sql_truth(bench.Case('walkthrough', status, gateway, app))
    _require(expected == TRUTH[status])
    g, a, event, line = expected[0]
    modes = {}
    candidates = build_comparison_candidates(*groups)
    for mode, verdict in MODES.items():
        left, right = candidates[mode]
        raw = bench._jsonl([dict(row, source=i, record=j) for i, group in enumerate((left, right), 1)
                            for j, row in enumerate(group, 1)])
        outcome = diagnose(sources, raw, status)
        observed = bench.sql_truth(bench.Case('walkthrough', status, left, right))
        _require((outcome.reason, outcome.exit_code) == verdict and outcome.expected_count == len(expected)
                 and outcome.actual_count == len(observed) and (observed == expected) == (outcome.exit_code == 0))
        _require(all(i == g and (j, name, num) in [(1, 'TimeoutError', 42), (2, 'RetryOK', 88)]
                     for i, j, name, num in observed))
        packet = outcome.replay_bytes
        _require((packet is not None) == (mode == 'swapped_app_alias'))
        if packet:
            _require(replay(packet)['reproduced'])
        modes[mode] = {
            'left': [row['request_id'] for row in left], 'right': [row['req'] for row in right],
            'matched': [answer[1] for answer in observed], 'code': outcome.exit_code, 'reason': outcome.reason,
            'replay': packet.decode('ascii') if packet else None,
        }
    briefs = {}
    replies = {}
    for lang in ('zh', 'en'):
        original = prepare_brief(sources, query, lang=lang)
        payload = original.payload_bytes
        _require(original.exit_code == 0 and original.answer_count == 1 and payload is not None)
        ending = f'| S1#{g} | S2#{a} | `{event}` | {line} |\n'.encode('ascii')
        _require(payload.endswith(ending))
        choices = _reply_choices(sources, query, payload, lang, g, event, line)
        _require(not replies or replies == choices)
        replies = choices
        other_line = next(row['line'] for row in app if row['line'] != line)
        altered = payload.removesuffix(ending) + ending.replace(f'| {line} |'.encode(), f'| {other_line} |'.encode())
        good = audit_brief(sources, payload, query, lang=lang)
        bad = audit_brief(sources, altered, query, lang=lang)
        _require(good.exit_code == 0 and bad.exit_code == 1 and bad.issue.code == 'brief_answer_mismatch')
        briefs[lang] = [
            {'text': data.decode('utf-8'), 'bytes': len(data), 'code': check.exit_code,
             'reason': check.to_public_dict()['reason_codes'][0]}
            for data, check in ((payload, good), (altered, bad))
        ]
    return {'gateway': g, 'app': a, 'modes': modes, 'briefs': briefs, 'replies': replies,
            'events': [{'name': row['event'], 'line': row['line']} for row in app]}


def _digest(block: str) -> str:
    return 'sha256-' + base64.b64encode(hashlib.sha256(block.encode('utf-8')).digest()).decode('ascii')


def build_page() -> bytes:
    template = (HERE / 'handoff_lab.html').read_text(encoding='utf-8')
    report = parse_json_object(REPORT.read_text(encoding='utf-8'))
    replies = reply_bench.run()
    _require(all(t['expected'] == t['actual'] for case in replies['cases'] for t in case['trials']))
    model = {'evidence': _benchmark(report), 'examples': {str(status): _examples(status) for status in TRUTH},
             'replySummary': replies['summary']}
    data = _json(model).replace('<', r'\u003c').replace('>', r'\u003e').replace('&', r'\u0026')
    _require(template.count('__LAB_MODEL__') == 1)
    page = template.replace('__LAB_MODEL__', data)
    for tag in ('script', 'style'):
        _require(page.count(f'<{tag}>') == page.count(f'</{tag}>') == 1)
        block = page.split(f'<{tag}>', 1)[1].split(f'</{tag}>', 1)[0]
        token = f'__{tag.upper()}_HASH__'
        _require(page.count(token) == 1)
        page = page.replace(token, _digest(block))
    return page.encode('utf-8')


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True, help='New standalone HTML file')
    args = parser.parse_args(argv)
    if args.out.suffix.lower() != '.html':
        print('lab_html_path_required')
        return 2
    try:
        page = build_page()
        write_exclusive_bytes(args.out, page)
    except ContractError as exc:
        print(exc.code)
        return 2
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        print('lab_evidence_unavailable')
        return 2
    print('lab_ready')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
