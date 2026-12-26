"""Exercise the synthetic 504 demo, full-file mutations and cited replies.

Check both the decision and the underlying reason in each CLI report.
The timer measures program execution only. CPython audit events give limited
local evidence and do not measure system-wide network activity.
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import time
from typing import Any, Mapping, Sequence

from tools.offline_audit import run_isolated_python_check
from traceveil.v2.report_contract import validate_v2_report

TIME_BUDGET_SECONDS = 180.0
CASE504_REL = Path("src/traceveil/v2/data/case504")

CONTRIBUTION_BOUNDARY: dict[str, tuple[str, ...]] = {
    "legacy_0_1_0_kernel": (
        "ordered JSONL schema-driven verify/transform CLI (traceveil-audit-v1)",
        "Aho-Corasick literal text residual scanner in core.py",
    ),
    "v2_new_capabilities": (
        "offline 504 equal-count mismatch demo & clean-copy coldstart",
        "question-specific handoff, final file recheck and citation-level reply verification",
        "multi-format adapters (request JSONL, Python traceback, terminal text) & policy conflict engine",
        "single-session ephemeral aliasing, finite projection, bounded Markdown/JSONL serializer",
        "independent final-byte audit (privacy residuals, scoped request bijection, traceback chain, coverage guards)",
        "immutable revision-bound VerifiedSnapshot, CLI scan/prepare/audit/bench, desktop Tk workbench, 120-case A-E benchmark",
    ),
    "currently_unverified": (
        "Linux and macOS native execution & remote CI runs",
        "official 40-case frozen release split (locked pending owner approval)",
        "third-party external tool real run & external user two-week reuse adoption",
    ),
}


def _distinct(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError('duplicate_key')
    return result


def _demo(data: dict) -> bool:
    truth = ['G1', 'A1', 'TimeoutError', 42]
    other = ['G1', 'A2', 'RetryOK', 88]
    cases = [('uniform_mask', [truth, other]), ('per_file_alias', []),
             ('swapped_app_alias', [other]), ('consistent_alias', [truth])]
    return (data['format'] == 'traceveil-demo-v1' and data['status'] == 'PASS'
            and data['synthetic_demo'] is True and data['truth'] == [truth]
            and len(data['cases']) == 4
            and all(row['name'] == name and row['answers'] == answers
                    and type(row['count']) is int and row['count'] == len(answers)
                    and row['legacy_status'] == ('PASS' if answers == [truth] else 'FAIL')
                    for row, (name, answers) in zip(data['cases'], cases, strict=True)))


def _full(data: dict, mode: str, reason: str) -> bool:
    validate_v2_report(data)
    normal = [('pass', ['zero_residuals']), ('pass', ['request_correlation_verified']),
              ('pass', ['candidate_aligned'])]
    expected = normal.copy()
    if reason == 'diagnostic_field_mismatch':
        expected[1] = ('fail', [reason, 'query_504_mismatch'])
    elif reason == 'original_value_residual':
        expected[0] = ('fail', [reason])
    elif reason == 'missing_source_record':
        expected[1:] = [('review', ['record_alignment_incomplete']), ('review', [reason])]
    fields = [data['sections'][name] for name in ('privacy', 'utility', 'coverage')]
    metrics = data['metrics']
    if (data['mode'] != mode or data['profile'] != 'request' or data['limited']
            or [(field['status'], field['reason_codes']) for field in fields] != expected
            or metrics['source_count'] != 2 or metrics['parsed_records'] != 4
            or metrics['comparable_links'] != (3 if data['exit_code'] == 3 else 4)):
        return False
    if data['exit_code'] == 0:
        return data['issue_count'] == 0
    return any(item['code'] == reason and item.get('source') == 2 and item.get('record') == 1
               and (reason != 'original_value_residual' or item.get('category') == 'user_identity')
               for item in data['issues'])


def _reply(data: dict, reason: str) -> bool:
    wrong = reason == 'reply_fact_mismatch'
    gap = reason == 'brief_not_verified'
    table_passed = not (wrong or gap)
    counts = (data['expected_references'], data['checked_references'], data['checked_groups'])
    if (data['format'] != 'traceveil-reply-report-v1' or data['reason'] != reason
            or data['scope'] != 'cited_table_facts_only' or data['table_verified'] is not table_passed
            or data['brief_verified'] is not (not gap) or data['root_cause_verified'] is not False
            or data['recommendations_verified'] is not False or not all(type(n) is int for n in counts)
            or counts != (int(not gap), int(table_passed), int(table_passed))):
        return False
    if wrong:
        return (data['reply_line'] == 3 and data['reply_columns'] == ['Line']
                and data['brief_reference'] == 'S1#1->S2#1')
    if data['reply_line'] is not None or data['brief_reference'] is not None or 'reply_columns' in data:
        return False
    if gap:
        issue = data['source_issue']
        return (data['brief_issue'] == issue['code'] == 'brief_placeholder_request_id'
                and issue['source'] == issue['record'] == 1 and 'S1#1' in data['next_step'])
    return data['brief_issue'] is None and data['source_issue'] is None


def _matches(raw: bytes, command: str, code: int, reason: str) -> bool:
    data = json.loads(raw, object_pairs_hook=_distinct)
    if command == 'demo':
        return _demo(data)
    if type(data['exit_code']) is not int or data['exit_code'] != code:
        return False
    if command == 'brief' or reason.startswith(('reply_', 'brief_')):
        if data['status'] != {0: 'pass', 1: 'fail', 3: 'review'}[code]:
            return False
        if command == 'brief':
            return (data['format'] == 'traceveil-brief-report-v1' and data['reason_codes'] == [reason]
                    and data['answer_count'] == 1 and data['issues'] == [])
        return _reply(data, reason)
    return _full(data, command, reason)


def run_offline_defense_rehearsal(
    repo_root: Path | str,
    *,
    external_cases: Sequence[Mapping[str, Any]] = (),
    budget_seconds: float = TIME_BUDGET_SECONDS,
) -> dict[str, Any]:
    """Execute a complete timed offline defense rehearsal in a fresh temp directory."""
    root = Path(repo_root).resolve()
    project_src = root / "src"
    case_dir = root / CASE504_REL
    decoy_name = "DEFENSE_DECOY_804.log"
    sentinels = ("DEMO_ONLY_NOT_A_CREDENTIAL", "demo_user", "r-17", "r-28", decoy_name)

    t_start = time.perf_counter()
    steps: list[dict[str, Any]] = []

    handoff: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp:
        cwd, home = Path(tmp) / 'stage', Path(tmp) / 'home'
        cwd.mkdir()
        home.mkdir()
        (cwd / decoy_name).write_bytes(b'unused\n')
        gw, app = cwd / 'gateway.jsonl', cwd / 'app.jsonl'
        gw.write_bytes((case_dir / gw.name).read_bytes())
        app.write_bytes((case_dir / app.name).read_bytes())
        sources = ['--source', gw.name, '--source', app.name]

        def step(group, name, args, code, reason, *, artifact=None, precondition=True):
            start = time.perf_counter()
            item = {'step': name, 'expected_exit': code, 'expected_reason': reason, 'actual_exit': None,
                    'network_attempts': 0, 'monitor_verified': False, 'report_verified': False}
            failures = []
            if not precondition:
                failures.append('prerequisite_failed')
            else:
                try:
                    res = run_isolated_python_check(
                        name, ['-m', 'traceveil', *args], project_src=project_src, cwd=cwd, home=home,
                        sentinels=sentinels, decoy_name=decoy_name, expected_exit_codes=(code,),
                        allowed_new_cwd_files=(artifact.name,) if artifact else (),
                        validate_stdout=lambda raw: _matches(raw, args[0], code, reason),
                    )
                    failures.extend(res.failure_reasons)
                    item.update(actual_exit=res.exit_code, network_attempts=res.network_attempts,
                                monitor_verified=res.monitor_verified, report_verified=res.report_verified)
                    if artifact and (not artifact.is_file() or artifact.is_symlink() or not artifact.stat().st_size):
                        failures.append('artifact_mismatch')
                except (OSError, subprocess.TimeoutExpired):
                    failures.append('step_unavailable')
            item.update(passed=not failures, failure_reasons=failures,
                        elapsed_ms=round((time.perf_counter() - start) * 1000, 2))
            group.append(item)
            return item['passed']

        step(steps, 'beat1_demo', ['demo', '--json'], 0, 'equal_count_wrong_link')
        full = cwd / 'share.md'
        ready = step(steps, 'beat2_prepare', ['prepare', *sources, '--kind', 'request-jsonl', '--format',
                                            'markdown', '--out', full.name], 0, 'request_correlation_verified',
                     artifact=full)
        clean = full.read_bytes() if ready else b''
        rows = [line for line in clean.splitlines(keepends=True) if b'"source":2,"record":1' in line]
        mutations = (
            ('beat2_audit_clean', full.name, clean, 0, 'request_correlation_verified'),
            ('beat3_audit_line_mutation', 'share_line88.md', clean.replace(b'"line":42', b'"line":88', 1),
             1, 'diagnostic_field_mismatch'),
            ('beat4_audit_backfill_residual', 'share_backfill.md',
             clean.replace(b'"question":""', b'"question":"check demo_user"', 1), 1, 'original_value_residual'),
            ('beat5_audit_no_evidence_review', 'share_dropped_a1.md',
             clean.replace(rows[0], b'', 1) if len(rows) == 1 else clean, 3, 'missing_source_record'),
        )
        for name, file, payload, code, reason in mutations:
            valid = ready and (code == 0 or payload != clean)
            if code and valid:
                (cwd / file).write_bytes(payload)
            step(steps, name, ['audit', *sources, '--kind', 'request-jsonl', '--candidate', file,
                               '--profile', 'request'], code, reason, precondition=valid)

        brief = cwd / 'sample.md'
        options = [*sources, '--status', '504', '--ask-table']
        ready = step(handoff, 'brief_create', ['brief', *options, '--out', brief.name], 0,
                     'brief_verified', artifact=brief)
        if ready and not brief.read_bytes().endswith(b'| S1#1 | S2#1 | `TimeoutError` | 42 |\n'):
            handoff[-1]['failure_reasons'].append('artifact_mismatch')
            ready = handoff[-1]['passed'] = False
        for name, code, reason in (('wrong-line', 1, 'reply_fact_mismatch'),
                                   ('verified', 0, 'reply_verified'),
                                   ('extra-text', 3, 'reply_unverified_text'),
                                   ('original-gap', 3, 'brief_not_verified')):
            gap = name == 'original-gap'
            filename = 'verified.md' if gap else name + '.md'
            if gap:
                (cwd / 'incomplete.jsonl').write_bytes(gw.read_bytes().replace(b'"r-17"', b'"-"', 1))
                options = ['--source', 'incomplete.jsonl', *options[2:]]
            else:
                (cwd / filename).write_bytes((root / 'examples/replies' / filename).read_bytes())
            step(handoff, name, ['audit', '--brief', *options, '--candidate', brief.name, '--reply', filename],
                 code, reason, precondition=ready)

    elapsed = time.perf_counter() - t_start
    all_steps = steps + handoff
    monitored = all(s['monitor_verified'] and s['network_attempts'] == 0 for s in all_steps)
    return {
        'format': 'traceveil-v2-defense-rehearsal-v1', 'version': 1,
        'synthetic_only': True, 'offline_verified': monitored, 'monitor_scope': 'cpython_audit_hooks',
        'passed': monitored and all(s['passed'] for s in all_steps) and elapsed <= budget_seconds,
        'total_elapsed_seconds': round(elapsed, 3), 'budget_seconds': budget_seconds,
        'within_budget': elapsed <= budget_seconds,
        'external_adoption_status': 'owner_supplied' if external_cases else 'unverified',
        'external_case_count': len(external_cases),
        'contribution_boundary': {k: list(v) for k, v in CONTRIBUTION_BOUNDARY.items()},
        'steps': steps, 'handoff_steps': handoff,
    }


if __name__ == '__main__':
    try:
        report = run_offline_defense_rehearsal(Path(__file__).resolve().parents[1])
    except (OSError, ValueError):
        report = {'passed': False, 'offline_verified': False, 'error': 'rehearsal_inputs_unavailable'}
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report['passed'] else 1)
