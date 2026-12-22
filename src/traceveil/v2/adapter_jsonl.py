"""Strict request-log JSONL adapter with source-positioned, redacted results."""

from dataclasses import dataclass, field
import json
from json.decoder import scanstring
from typing import Any

from .contracts import (
    ContractError, ExitCode, InputKind, IssueRef, Location, Record, RecordKind,
    SectionResult, SectionStatus, Source, TextSpan,
)


@dataclass(frozen=True, slots=True)
class RequestJSONLConfig:
    """Explicit semantic field bindings; no automatic same-name merging."""

    request_fields: tuple[str, ...] = ("request_id", "req")
    status_field: str = "status"
    event_field: str = "event"
    line_field: str = "line"


DEFAULT_REQUEST_CONFIG = RequestJSONLConfig()


@dataclass(frozen=True, slots=True)
class FieldSpan:
    """Internal field source slice; field names are hidden from repr/public output."""

    location: Location
    field_name: str = field(repr=False)
    span: TextSpan


@dataclass(frozen=True, slots=True)
class AdapterResult:
    source_id: int
    result: SectionResult
    records: tuple[Record, ...]
    issues: tuple[IssueRef, ...]
    field_spans: tuple[FieldSpan, ...] = field(repr=False)

    @property
    def status(self):
        return self.result.status

    @property
    def exit_code(self):
        return {
            SectionStatus.PASS: int(ExitCode.PASS),
            SectionStatus.FAIL: int(ExitCode.FAIL),
            SectionStatus.ERROR: int(ExitCode.ERROR),
            SectionStatus.REVIEW: int(ExitCode.REVIEW),
            SectionStatus.NA: int(ExitCode.REVIEW),
        }[self.result.status]

    @property
    def issue_codes(self):
        return tuple(issue.code for issue in self.issues)

    def to_public_dict(self):
        return {
            "source": self.source_id,
            "status": str(self.result.status),
            "exit_code": self.exit_code,
            "section": self.result.to_public_dict(),
            "records": [record.to_public_dict() for record in self.records],
            "issues": [issue.to_public_dict() for issue in self.issues],
        }


def _pairs(items):
    output = {}
    for key, value in items:
        if key in output:
            raise ContractError("duplicate_json_key")
        output[key] = value
    return output


def _constant(_token):
    raise ContractError("nonfinite_json_number")


def _decode_line(text):
    failed = False
    value = None
    code = "invalid_json"
    try:
        value = json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)
    except ContractError as error:
        failed = True
        code = error.code
    except RecursionError:
        failed = True
        code = "input_too_deep"
    except (ValueError, OverflowError):
        failed = True
    if failed:
        raise ContractError(code)
    if type(value) is not dict:
        raise ContractError("record_not_object")
    return value


def _scan_string(text, start):
    if start >= len(text) or text[start] != '"':
        raise ValueError
    _, end = scanstring(text, start + 1, True)
    return end


def _scan_value(text, start):
    cursor = start
    if cursor >= len(text):
        raise ValueError
    if text[cursor] == '"':
        return _scan_string(text, cursor)
    if text[cursor] in "[{":
        stack = ["]" if text[cursor] == "[" else "}"]
        cursor += 1
        in_string = False
        while cursor < len(text) and stack:
            char = text[cursor]
            if in_string:
                if char == "\\":
                    cursor += 2
                    continue
                if char == '"':
                    in_string = False
            elif char == '"':
                in_string = True
            elif char == "[":
                stack.append("]")
            elif char == "{":
                stack.append("}")
            elif char in "]}":
                if char != stack[-1]:
                    raise ValueError
                stack.pop()
            cursor += 1
        if stack:
            raise ValueError
        return cursor
    while cursor < len(text) and text[cursor] not in ",}] \t\r\n":
        cursor += 1
    if cursor == start:
        raise ValueError
    return cursor


def _skip_space(text, cursor):
    while cursor < len(text) and text[cursor] in " \t\r\n":
        cursor += 1
    return cursor


def _object_value_spans(text, start, absolute_base):
    """Lex top-level object member value slices after stdlib JSON validated it."""
    if start >= len(text) or text[start] != "{":
        raise ValueError
    spans = {}
    if (
        text.find(" ") < 0
        and text.find("\t") < 0
        and text.find("\r") < 0
        and text.find("\n") < 0
    ):
        cursor = start + 1
        if cursor < len(text) and text[cursor] == "}":
            return spans
        while cursor < len(text):
            key_start = cursor
            if text[key_start] != '"':
                raise ValueError
            key, key_end = scanstring(text, key_start + 1, True)
            if key_end >= len(text) or text[key_end] != ":":
                raise ValueError
            value_start = key_end + 1
            value_end = _scan_value(text, value_start)
            spans[key] = (
                absolute_base + value_start,
                absolute_base + value_end,
                value_start,
                value_end,
            )
            cursor = value_end
            if cursor < len(text) and text[cursor] == ",":
                cursor += 1
                continue
            if cursor < len(text) and text[cursor] == "}":
                return spans
            raise ValueError
        raise ValueError

    cursor = _skip_space(text, start + 1)
    if cursor < len(text) and text[cursor] == "}":
        return spans
    while cursor < len(text):
        key_start = cursor
        if key_start >= len(text) or text[key_start] != '"':
            raise ValueError
        key, key_end = scanstring(text, key_start + 1, True)
        cursor = _skip_space(text, key_end)
        if cursor >= len(text) or text[cursor] != ":":
            raise ValueError
        value_start = _skip_space(text, cursor + 1)
        value_end = _scan_value(text, value_start)
        spans[key] = (
            absolute_base + value_start,
            absolute_base + value_end,
            value_start,
            value_end,
        )
        cursor = _skip_space(text, value_end)
        if cursor < len(text) and text[cursor] == ",":
            cursor = _skip_space(text, cursor + 1)
            continue
        if cursor < len(text) and text[cursor] == "}":
            return spans
        raise ValueError
    raise ValueError


def _resolve_nested(document, text, spans, path, absolute_base):
    if "." not in path:
        entry = spans.get(path)
        if entry is None:
            return None, None, None
        start, end, _, _ = entry
        return document[path], (start, end), None

    parts = path.split(".")
    literal = path in document
    nested = True
    current = document
    current_start = 0
    current_base = absolute_base
    nested_span = None
    for part in parts:
        if type(current) is not dict or part not in current:
            nested = False
            break
        child_spans = _object_value_spans(text, current_start, current_base)
        entry = child_spans.get(part)
        if entry is None:
            nested = False
            break
        nested_span = entry
        current = current[part]
        current_start = entry[2]
        current_base = absolute_base
    literal_span = spans.get(path) if literal else None
    if literal and nested and len(parts) > 1:
        return None, None, "ambiguous_field_path"
    if literal:
        start, end, _, _ = literal_span
        return document[path], (start, end), None
    if nested:
        start, end, _, _ = nested_span
        return current, (start, end), None
    return None, None, None


def _valid_config(config):
    if not isinstance(config, RequestJSONLConfig):
        return False
    if type(config.request_fields) is not tuple or not config.request_fields:
        return False
    names = list(config.request_fields) + [config.status_field, config.event_field, config.line_field]
    if any(type(name) is not str or not name or any(not part for part in name.split("."))
           for name in names):
        return False
    if len(set(config.request_fields)) != len(config.request_fields):
        return False
    return len(set(names)) == len(names)


def _error_result(source_id, code, record_index=None):
    issue = IssueRef(
        code=code, section="utility", severity="error",
        source=source_id, record=record_index,
    )
    section = SectionResult("utility", SectionStatus.ERROR, (code,), 0, 1)
    return AdapterResult(source_id, section, (), (issue,), ())


def _span(start, end):
    return TextSpan(start, end, start, end)


def _review_issue(source_id, record_index, code):
    return IssueRef(
        code=code, section="utility", severity="review",
        source=source_id, record=record_index,
    )


def adapt_jsonl_source(source, *, config=DEFAULT_REQUEST_CONFIG, _fast: bool = False):
    """Parse one declared request-JSONL Source into internal Records.

    Malformed declared JSONL is an atomic ERROR. Valid but incomplete or
    ambiguous records remain available as internal records with REVIEW status.
    Public fields are a finite diagnostic projection; identifiers and every
    undeclared/unknown field remain only in repr-redacted raw_fields.
    """
    if not isinstance(source, Source):
        return _error_result(1, "invalid_source")
    if source.declared_kind is not InputKind.REQUEST_JSONL:
        return _error_result(source.source_id, "declared_jsonl_invalid")
    if not _valid_config(config):
        return _error_result(source.source_id, "invalid_adapter_config")

    lines = source.raw_text.splitlines(keepends=True)
    if not lines:
        issue = _review_issue(source.source_id, None, "no_records")
        section = SectionResult("utility", SectionStatus.REVIEW, ("no_records",), 0, 1)
        return AdapterResult(source.source_id, section, (), (issue,), ())

    records = []
    spans = []
    issues = []
    offset = 0
    for record_index, physical_line in enumerate(lines, 1):
        text = physical_line.rstrip("\r\n")
        fast_mode = bool(_fast and config == DEFAULT_REQUEST_CONFIG and text and text[0] == "{" and " " not in text and "\t" not in text)
        try:
            document = _decode_line(text)
            members = {} if fast_mode else _object_value_spans(text, _skip_space(text, 0), offset)
        except ContractError as error:
            return _error_result(source.source_id, error.code, record_index)
        except (ValueError, RecursionError):
            return _error_result(source.source_id, "invalid_json", record_index)

        line_span = _span(offset, offset + len(text))
        location = Location(source.source_id, record_index, record_index, line_span)
        raw_fields = document
        public_fields = {}
        resolved_fields = {}

        request_matches = []
        ambiguous_path = False
        for request_field in config.request_fields:
            if fast_mode and "." not in request_field:
                value, value_span, problem = (
                    (document[request_field], None, None)
                    if request_field in document else (None, None, None)
                )
            else:
                value, value_span, problem = _resolve_nested(
                    document, text, members, request_field, offset,
                )
            if problem == "ambiguous_field_path":
                ambiguous_path = True
            elif value_span is not None or (
                fast_mode and "." not in request_field and request_field in document
            ):
                request_matches.append((request_field, value, value_span))
        if ambiguous_path:
            issues.append(_review_issue(source.source_id, record_index, "ambiguous_field_path"))
        elif len(request_matches) > 1:
            issues.append(_review_issue(source.source_id, record_index, "ambiguous_request_id"))
        elif not request_matches:
            issues.append(_review_issue(source.source_id, record_index, "missing_request_id"))
        else:
            field_name, request_value, request_span = request_matches[0]
            if request_value is None or request_value == "":
                issues.append(_review_issue(source.source_id, record_index, "empty_request_id"))
            elif type(request_value) not in (str, int):
                issues.append(_review_issue(source.source_id, record_index, "unsupported_request_id_type"))
            else:
                if request_span is not None:
                    spans.append(FieldSpan(location, field_name, _span(*request_span)))
                # Keep the resolved semantic value in a private, typed view.
                # ``raw_fields`` intentionally remains the original top-level
                # object for privacy and unknown-field scanning, while callers
                # that consume dotted bindings use this canonical value.
                resolved_fields["request"] = request_value

        for config_name, public_name, code in (
            (config.status_field, "status", "invalid_status_type"),
            (config.event_field, "event", "invalid_event_type"),
            (config.line_field, "line", "invalid_line_type"),
        ):
            if fast_mode and "." not in config_name:
                value, value_span, problem = (
                    (document[config_name], None, None)
                    if config_name in document else (None, None, None)
                )
            else:
                value, value_span, problem = _resolve_nested(document, text, members, config_name, offset)
            if problem == "ambiguous_field_path":
                issues.append(_review_issue(source.source_id, record_index, "ambiguous_field_path"))
                continue
            if value_span is None and (not fast_mode or config_name not in document):
                continue
            supported = (
                type(value) is int if public_name in {"status", "line"}
                else type(value) is str
            )
            if not supported:
                issues.append(_review_issue(source.source_id, record_index, code))
                continue
            if public_name == "status" and value < 1:
                issues.append(_review_issue(source.source_id, record_index, "invalid_status_value"))
                continue
            if public_name == "line" and value < 1:
                issues.append(_review_issue(source.source_id, record_index, "invalid_line_value"))
                continue
            if public_name == "event" and not value:
                issues.append(_review_issue(source.source_id, record_index, "invalid_event_value"))
                continue
            public_fields[public_name] = value
            resolved_fields[public_name] = value
            if value_span is not None:
                spans.append(FieldSpan(location, config_name, _span(*value_span)))

        try:
            record = Record(
                location,
                RecordKind.REQUEST_RECORD,
                text,
                raw_fields,
                public_fields,
                resolved_fields,
            )
        except ContractError as error:
            return _error_result(source.source_id, error.code, record_index)
        records.append(record)
        offset += len(physical_line)

    status = SectionStatus.REVIEW if issues else SectionStatus.PASS
    reason_codes = tuple(dict.fromkeys(issue.code for issue in issues))
    section = SectionResult("utility", status, reason_codes, len(records), len(issues))
    return AdapterResult(source.source_id, section, tuple(records), tuple(issues), tuple(spans))
