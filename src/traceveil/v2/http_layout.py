"""Explicit, local HTTP field selection and ordered source grouping."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re

from .adapter_jsonl import DEFAULT_REQUEST_CONFIG, RequestJSONLConfig
from .contracts import MAX_SOURCES, ContractError, parse_json_object
from .detect_secrets import ALL_HIGH_RISK_KEYS, normalize_secret_key

LAYOUT_FORMAT = 'traceveil-http-layout-v1'
MAX_LAYOUT_BYTES = 8192
_MAX_FIELDS = 8
_PART = re.compile(r'[A-Za-z_@][A-Za-z0-9_@-]{0,63}')
_KEYS = {'format', 'request_fields', 'status_field', 'event_field', 'line_field', 'groups'}


def _validate_config(config: RequestJSONLConfig) -> None:
    if (type(config) is not RequestJSONLConfig or type(config.request_fields) is not tuple
            or not 1 <= len(config.request_fields) <= _MAX_FIELDS):
        raise ContractError('invalid_http_layout')
    names = (*config.request_fields, config.status_field, config.event_field, config.line_field)
    for name in names:
        if type(name) is not str or not 1 <= len(name) <= 192:
            raise ContractError('invalid_http_layout')
        parts = name.split('.')
        if (len(parts) > 8 or any(not _PART.fullmatch(part) for part in parts)
                or any(normalize_secret_key(part) in ALL_HIGH_RISK_KEYS for part in parts)):
            raise ContractError('invalid_http_layout')
    if len(set(names)) != len(names) or any(x.startswith(y + '.') for x in names for y in names):
        raise ContractError('ambiguous_http_layout')


@dataclass(frozen=True, slots=True)
class HTTPLayout:
    """An ordered group number per source, or one shared scope by default.

    Do not include local field names in reports or in the shared artifact.
    The caller must retain the original layout to rerun the same check.
    """
    config: RequestJSONLConfig = field(default=DEFAULT_REQUEST_CONFIG, repr=False)
    groups: tuple[int, ...] = field(default=(), repr=False)

    def __post_init__(self) -> None:
        _validate_config(self.config)
        if (type(self.groups) is not tuple or len(self.groups) > MAX_SOURCES
                or any(type(g) is not int or not 1 <= g <= MAX_SOURCES for g in self.groups)):
            raise ContractError('invalid_http_groups')

    def scopes(self, source_count: int) -> dict[int, str]:
        if (type(source_count) is not int or not 1 <= source_count <= MAX_SOURCES
                or self.groups and len(self.groups) != source_count):
            raise ContractError('http_group_count_mismatch')
        return {number: f'group-{group}' for number, group in enumerate(self.groups, 1)}

    def options(self, source_count: int) -> dict:
        return {'config': self.config, 'source_scopes': self.scopes(source_count)}


DEFAULT_HTTP_LAYOUT = HTTPLayout()


def parse_http_layout(data: bytes) -> HTTPLayout:
    """Parse only a small declarative layout. Never interpret paths, expressions or code."""
    if type(data) is not bytes or not 0 < len(data) <= MAX_LAYOUT_BYTES:
        raise ContractError('invalid_http_layout')
    try:
        obj = parse_json_object(data.decode('utf-8'))
    except (UnicodeError, ContractError, RecursionError):
        raise ContractError('invalid_http_layout') from None
    if obj.get('format') != LAYOUT_FORMAT or obj.keys() - _KEYS or len(obj) < 2:
        raise ContractError('invalid_http_layout')
    if 'groups' in obj and (type(obj['groups']) is not list or not obj['groups']):
        raise ContractError('invalid_http_groups')
    if 'request_fields' in obj and type(obj['request_fields']) is not list:
        raise ContractError('invalid_http_layout')
    cfg = RequestJSONLConfig(
        request_fields=tuple(obj.get('request_fields', DEFAULT_REQUEST_CONFIG.request_fields)),
        status_field=obj.get('status_field', DEFAULT_REQUEST_CONFIG.status_field),
        event_field=obj.get('event_field', DEFAULT_REQUEST_CONFIG.event_field),
        line_field=obj.get('line_field', DEFAULT_REQUEST_CONFIG.line_field),
    )
    return HTTPLayout(cfg, tuple(obj.get('groups', ())))


def read_http_layout(path: Path) -> HTTPLayout:
    try:
        with path.open('rb') as stream:
            data = stream.read(MAX_LAYOUT_BYTES + 1)
    except (OSError, ValueError):
        raise ContractError('http_layout_read_error') from None
    return parse_http_layout(data)
