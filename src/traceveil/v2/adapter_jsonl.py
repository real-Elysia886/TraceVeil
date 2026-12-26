"""Strict request-log JSONL adapter with source-positioned, redacted results."""

from dataclasses import dataclass, field
from json.decoder import scanstring

from .contracts import (
    physical_lines,
    ContractError, ExitCode, FindingCategory, InputKind, IssueRef, Location, Record, RecordKind,
    SectionResult, SectionStatus, Source, TextSpan, parse_json_object,
)


@dataclass(frozen=True, slots=True)
class RequestJSONLConfig:
    """Explicit semantic field bindings; no automatic same-name merging."""

    request_fields: tuple[str, ...] = ("request_id", "req")
    status_field: str = "status"
    event_field: str = "event"
    line_field: str = "line"

    def reserved_keys(self) -> set[str]:
        """Skip bound columns, their dotted roots and the literal local row id."""
        names = {*self.request_fields, self.status_field, self.event_field, self.line_field}
        return names | {name.partition(".")[0] for name in names} | {"id"}


DEFAULT_REQUEST_CONFIG = RequestJSONLConfig()

# Detection also looks for identities outside this finite projection schema.
_ENTITY_FIELDS = {
    "host": ("host", FindingCategory.HOST),
    "hostname": ("host", FindingCategory.HOST),
    "fqdn": ("host", FindingCategory.HOST),
    "server": ("host", FindingCategory.HOST),
    "user": ("user", FindingCategory.USER_IDENTITY),
    "username": ("user", FindingCategory.USER_IDENTITY),
    "email": ("email", FindingCategory.EMAIL),
    "user_email": ("email", FindingCategory.EMAIL),
    "ip": ("ip", FindingCategory.IP_ADDRESS),
    "client_ip": ("ip", FindingCategory.IP_ADDRESS),
    "source_ip": ("ip", FindingCategory.IP_ADDRESS),
    "dest_ip": ("ip", FindingCategory.IP_ADDRESS),
    "file": ("file", FindingCategory.FILENAME),
}


def normalize_request_key(key: str) -> str:
    return key.strip().lower().replace("-", "_")


def request_entity_field(name: str, value: object) -> tuple[str, FindingCategory] | None:
    """A known column name does not make an object, number or blank string a supported identity."""
    if type(value) is str and value.strip():
        return _ENTITY_FIELDS.get(name)
    return None


def uncovered_field_issue(location: Location, value: object) -> IssueRef:
    is_text = type(value) is str and bool(value.strip())
    return IssueRef(
        code="uncovered_free_text" if is_text else "dropped_unapproved_field",
        section="coverage", severity="review",
        source=location.source, record=location.record, line=location.line,
        category=FindingCategory.UNCOVERED_TEXT if is_text else None,
    )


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


_MISSING = object()
_AMBIGUOUS = object()


def _resolve_field(document, text, spans, path, offset):
    """Resolve literal and dotted names independently of optional token coordinates."""
    literal = document.get(path, _MISSING)
    if "." in path:
        current, members = document, spans
        parts = path.split(".")
        for index, part in enumerate(parts):
            if type(current) is not dict or part not in current:
                break
            current = current[part]
            if members is not None:
                entry = members[part]
                if index + 1 < len(parts) and type(current) is dict:
                    members = _object_value_spans(text, entry[2], offset)
        else:
            if literal is not _MISSING:
                return _AMBIGUOUS, None
            return current, None if spans is None else entry[:2]
    if literal is _MISSING or spans is None:
        return literal, None
    return literal, spans[path][:2]


def _valid_config(config):
    if not isinstance(config, RequestJSONLConfig):
        return False
    if type(config.request_fields) is not tuple or not config.request_fields:
        return False
    names = list(config.request_fields) + [config.status_field, config.event_field, config.line_field]
    if any(type(name) is not str or not name or any(not part for part in name.split("."))
           for name in names):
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


def adapt_jsonl_source(
    source: Source, *, config: RequestJSONLConfig = DEFAULT_REQUEST_CONFIG, include_field_spans: bool = True,
) -> AdapterResult:
    """Parse one declared request-JSONL Source into internal Records.

    Malformed declared JSONL is an atomic ERROR. Valid but incomplete or
    ambiguous records remain available as internal records with REVIEW status.
    Public fields are a finite diagnostic projection; identifiers and every
    undeclared/unknown field remain only in repr-redacted raw_fields.
    Callers that need only record coordinates can skip the extra token scan.
    Strict decoding, field resolution and physical line positions are identical.
    """
    if not isinstance(source, Source):
        return _error_result(1, "invalid_source")
    if source.declared_kind is not InputKind.REQUEST_JSONL:
        return _error_result(source.source_id, "declared_jsonl_invalid")
    if not _valid_config(config):
        return _error_result(source.source_id, "invalid_adapter_config")

    lines = physical_lines(source.raw_text, keepends=True)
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
        try:
            document = parse_json_object(text)
            members = _object_value_spans(text, _skip_space(text, 0), offset) if include_field_spans else None
        except ContractError as error:
            return _error_result(source.source_id, error.code, record_index)
        except (ValueError, RecursionError):
            return _error_result(source.source_id, "invalid_json", record_index)

        line_span = _span(offset, offset + len(text))
        location = Location(source.source_id, record_index, record_index, line_span)
        public_fields = {}
        resolved_fields = {}

        request_matches = []
        ambiguous_path = False
        for request_field in config.request_fields:
            value, value_span = _resolve_field(document, text, members, request_field, offset)
            if value is _AMBIGUOUS:
                ambiguous_path = True
            elif value is not _MISSING:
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
                # Preserve the typed value and span. Join eligibility is a
                # separate decision from parsing and read-only privacy scans.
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
            value, value_span = _resolve_field(document, text, members, config_name, offset)
            if value is _AMBIGUOUS:
                issues.append(_review_issue(source.source_id, record_index, "ambiguous_field_path"))
                continue
            if value is _MISSING:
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
                document,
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
