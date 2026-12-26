"""A finite, value-free representation of a three-position HTTP association switch."""

from __future__ import annotations

from collections.abc import Mapping
import json
from typing import Any

from .contracts import ContractError, InputKind, LocalDiagnosticQuery, QueryKind, parse_json_object
from .ingest import paste_input, read_sources
from .service import audit_candidate
from .verify_request import _CanonicalRequestRow

MAX_REPLAY_BYTES = 4096
Position = tuple[int, int]
_GROUPS = ((1, 1, 1), (1, 1, 2), (1, 2, 2), (1, 2, 3))


def _lines(rows: list[dict]) -> str:
    return ''.join(json.dumps(row, separators=(',', ':')) + '\n' for row in rows)


def _encode(value: dict) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode('ascii')


def _links(rows: list[dict], skip: int | None = None) -> list[tuple[int, int]]:
    """Small independent enumerator. No adapter, generator map or audit outcome."""
    return [(i, j) for i, g in enumerate(rows) if i != skip and g.get('status') == 504
            for j, a in enumerate(rows) if j != skip and i != j and 'event' in a and 'line' in a
            and type(g['req']) is type(a['req']) and g['req'] == a['req']]


def _switch(original: list[dict], swapped: list[dict], skip: int | None = None) -> bool:
    before, after = _links(original, skip), _links(swapped, skip)
    return (len(before) == len(after) == 1 and before[0][0] == after[0][0]
            and before[0][1] != after[0][1])


def _canonical(groups: list[int], original: list[dict], swapped: list[dict]) -> dict[str, Any]:
    """Normalize the two actual equivalence relations independently.

    Keep the order of the three positions, source boundaries and ID types.
    Neither textual nor numeric user values are interpolated in the output.
    Only a single gateway and two separate application roles are supported.
    """
    if (type(groups) is not list or tuple(groups) not in _GROUPS or any(type(i) is not int for i in groups)
            or type(original) is not list or type(swapped) is not list or len(original) != 3 or len(swapped) != 3):
        raise ValueError
    for old, new in zip(original, swapped, strict=True):
        for row in (old, new):
            if type(row) is not dict or type(row.get('req')) not in (int, str) or row['req'] == '':
                raise ValueError
            if set(row) == {'req', 'status'}:
                if type(row['status']) is not int or row['status'] != 504:
                    raise ValueError
            elif (set(row) != {'req', 'event', 'line'} or type(row['event']) is not str or not row['event']
                  or type(row['line']) is not int or row['line'] < 1):
                raise ValueError
        if any(old.get(k) != new.get(k) for k in ('status', 'event', 'line')):
            raise ValueError
    if not _switch(original, swapped):
        raise ValueError
    g, expected = _links(original)[0]
    _, actual = _links(swapped)[0]
    # The answer switch determines all three roles. With three rows there
    # cannot be any unused key class or extra application to export.
    def project(rows: list[dict], *, source: bool) -> list[dict]:
        target = rows[g]['req']
        output = []
        for index, row in enumerate(rows):
            same = type(row['req']) is type(target) and row['req'] == target
            if type(row['req']) is int:
                alias = (4101 if source else 5101) + int(not same)
            else:
                alias = ('source_' if source else 'alias_') + ('A' if same else 'B')
            if index == g:
                output.append({'req': alias, 'status': 504})
            else:
                output.append({'req': alias,
                               'event': 'TimeoutError' if row['event'] == rows[expected]['event'] else 'RetryOK',
                               'line': 42 if row['line'] == rows[expected]['line'] else 88})
        return output

    before = project(original, source=True)
    bad = project(swapped, source=False)
    fixed = [dict(row, req='alias_B' if i == actual else 'alias_A') for i, row in enumerate(before)]
    if (_links(before) != _links(original) or _links(bad) != _links(swapped)
            or _links(fixed) != _links(before)):
        raise ValueError
    return {'format': 'traceveil-replay-v2', 'synthetic': True, 'source_groups': groups,
            'original': before, 'swapped': bad, 'corrected': fixed}


def reduce_switch(
    before: Mapping[Position, _CanonicalRequestRow],
    after: Mapping[Position, _CanonicalRequestRow],
    gateway: Position,
    lost: Position,
    gained: Position,
    status: int,
) -> bytes | None:
    """Project a selected switch. Reject dual-role rows and changed diagnoses."""
    ordered = sorted((gateway, lost, gained))
    if len(set(ordered)) != 3:
        return None
    local_sources: dict[int, int] = {}
    groups = [local_sources.setdefault(s, len(local_sources) + 1) for s, _ in ordered]

    def select(rows: Mapping[Position, _CanonicalRequestRow]) -> list[dict]:
        selected = []
        for pos in ordered:
            item = rows[pos]
            if item.key is None:
                raise ValueError
            if pos == gateway:
                if item.status != status or item.event is not None or item.diag_line is not None:
                    raise ValueError
                selected.append({'req': item.key[1], 'status': 504})
            else:
                if item.status is not None or not item.is_app:
                    raise ValueError
                selected.append({'req': item.key[1], 'event': item.event, 'line': item.diag_line})
        return selected

    try:
        original, changed = select(before), select(after)
        if (_links(original) != [(ordered.index(gateway), ordered.index(lost))]
                or _links(changed) != [(ordered.index(gateway), ordered.index(gained))]):
            return None
        return _encode(_canonical(groups, original, changed))
    except (ValueError, KeyError):
        return None


def _read_packet(data: bytes) -> dict[str, Any]:
    if type(data) is not bytes or not 0 < len(data) <= MAX_REPLAY_BYTES:
        raise ContractError('invalid_replay')
    try:
        packet = parse_json_object(data.decode('utf-8'))
        legacy = packet.get('format') == 'traceveil-replay-v1'
        groups = [1, 1, 1] if legacy else packet['source_groups']
        expected = _canonical(groups, packet['original'], packet['swapped'])
        if legacy:
            # v1 had exactly eight forms. Its gateway always appeared first
            # and its source and candidate IDs were always strings.
            if ('status' not in expected['original'][0]
                    or any(type(row['req']) is not str for key in ('original', 'swapped') for row in expected[key])):
                raise ValueError
            del expected['source_groups']
            expected['format'] = 'traceveil-replay-v1'
        # Canonical serialization distinguishes True from 1 and 42 from 42.0.
        if _encode(packet) != _encode(expected):
            raise ValueError
        return packet
    except (ContractError, ValueError, UnicodeError, KeyError, TypeError, RecursionError):
        raise ContractError('invalid_replay') from None


def same_reduction(packet: bytes, local: bytes | None) -> bool:
    """Compare exact normalized structures, ignoring JSON whitespace and key order."""
    return local is not None and _encode(_read_packet(packet)) == _encode(_read_packet(local))


def replay(data: bytes) -> dict[str, Any]:
    """Independently check the selected switch, its correction and deletion minimality."""
    packet = _read_packet(data)
    groups = packet.get('source_groups', [1, 1, 1])
    files: list[list[dict]] = [[] for _ in range(max(groups))]
    positions = []
    for source, row in zip(groups, packet['original'], strict=True):
        files[source - 1].append(row)
        positions.append((source, len(files[source - 1])))
    sources = read_sources([paste_input(_lines(rows), declared_kind=InputKind.REQUEST_JSONL) for rows in files])
    query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=504)
    results = {}
    for label in ('swapped', 'corrected'):
        rows = [dict(row, source=s, record=r) for row, (s, r) in zip(packet[label], positions, strict=True)]
        outcome = audit_candidate(sources, _lines(rows).encode('ascii'), profile='request', query=query)
        summary = outcome.report.query_summary or {}
        results[label] = {
            'exit_code': outcome.exit_code,
            'shared': summary.get('matched_count'),
            'missing': summary.get('missing_match_count'),
            'extra': summary.get('extra_match_count'),
        }
    old, bad = packet['original'], packet['swapped']
    minimal = _switch(old, bad) and all(not _switch(old, bad, omit) for omit in range(3))
    confirmed = (minimal and results['swapped'] == {'exit_code': 1, 'shared': 0, 'missing': 1, 'extra': 1}
                 and results['corrected'] == {'exit_code': 0, 'shared': 1, 'missing': 0, 'extra': 0})
    return {'format': 'traceveil-replay-result-v1', 'synthetic': True, 'reproduced': confirmed, **results,
            'witness': {'source_count': len(files), 'records': len(positions), 'minimal_by_deletion': minimal,
                        'original_pair': [positions[i] for i in _links(old)[0]],
                        'swapped_pair': [positions[i] for i in _links(bad)[0]]}}
