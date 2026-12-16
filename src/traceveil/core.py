"""No source values, digests, or exception text are included in audit reports.

Records are aligned by position. This checks consistent renaming under an
explicit contract; it does not authenticate an entity's intended new identity.
"""

from collections import Counter, deque
from copy import deepcopy
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import re
import secrets
import uuid


class TraceVeilError(ValueError):
    """An error with a fixed, non-sensitive public code and optional position."""

    def __init__(self, code, record_index=None):
        self.code = code
        self.record_index = record_index
        super().__init__(code)


MISSING = object()


def _typed(value):
    if value is None:
        return ("null",)
    if type(value) is bool:
        return ("bool", value)
    if type(value) is int:
        return ("int", value)
    if type(value) is float and math.isfinite(value):
        return ("float", value.hex())
    if type(value) is str:
        return ("str", value)
    if type(value) is list:
        return ("list", tuple(_typed(v) for v in value))
    if type(value) is dict:
        return ("object", tuple(sorted((k, _typed(v)) for k, v in value.items())))
    raise TraceVeilError("invalid_json_value")


def _validate_json(value):
    """Validate API inputs as strictly as CLI inputs (including Unicode)."""
    pending = [value]
    while pending:
        item = pending.pop()
        if item is None or type(item) in (bool, int):
            continue
        if type(item) is str:
            try:
                item.encode("utf-8")
            except UnicodeError:
                raise TraceVeilError("invalid_unicode") from None
        elif type(item) is float:
            if not math.isfinite(item):
                raise TraceVeilError("invalid_json_value")
        elif type(item) is list:
            pending.extend(item)
        elif type(item) is dict:
            if any(type(k) is not str for k in item):
                raise TraceVeilError("invalid_json_key")
            pending.extend(item.keys())
            pending.extend(item.values())
        else:
            raise TraceVeilError("invalid_json_value")


def _paths(value):
    if type(value) is not list or any(
        type(p) is not str or not p or any(not bit for bit in p.split("."))
        for p in value
    ) or len(set(value)) != len(value):
        raise TraceVeilError("invalid_schema_paths")
    return tuple(value)


@dataclass(frozen=True)
class Namespace:
    name: str
    fields: tuple
    ignore_values: frozenset


@dataclass(frozen=True)
class Link:
    name: str
    fields: tuple


@dataclass(frozen=True)
class Schema:
    namespaces: tuple
    preserve_fields: tuple
    scan_text_fields: tuple
    links: tuple


def load_schema(document):
    """Parse a TraceVeil contract (not a JSON Schema draft implementation)."""
    _validate_json(document)
    allowed = {"version", "namespaces", "preserve_fields", "scan_text_fields", "links"}
    if type(document) is not dict or set(document) - allowed:
        raise TraceVeilError("invalid_schema")
    if type(document.get("version")) is not int or document["version"] != 1:
        raise TraceVeilError("unsupported_schema_version")
    raw = document.get("namespaces")
    if type(raw) is not dict or not raw:
        raise TraceVeilError("invalid_schema_namespaces")
    namespaces = []
    entity_paths = []
    for name, spec in raw.items():
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", name):
            raise TraceVeilError("invalid_namespace_name")
        if type(spec) is not dict or set(spec) - {"fields", "ignore_values"}:
            raise TraceVeilError("invalid_namespace")
        fields = _paths(spec.get("fields"))
        ignored = spec.get("ignore_values", [])
        if not fields or type(ignored) is not list or any(
            v is not None and type(v) not in (str, int) for v in ignored
        ):
            raise TraceVeilError("invalid_namespace")
        namespaces.append(Namespace(name, fields, frozenset(_typed(v) for v in ignored)))
        entity_paths.extend(fields)
    preserve = _paths(document.get("preserve_fields", []))
    scan = _paths(document.get("scan_text_fields", []))
    protected = entity_paths + list(preserve)
    for i, path in enumerate(protected):
        if any(path == other or path.startswith(other + ".") or other.startswith(path + ".")
               for other in protected[:i]):
            raise TraceVeilError("overlapping_schema_paths")
    raw_links = document.get("links", [])
    if type(raw_links) is not list:
        raise TraceVeilError("invalid_schema_links")
    links = []
    link_names = set()
    for item in raw_links:
        if type(item) is not dict or set(item) != {"name", "fields"}:
            raise TraceVeilError("invalid_schema_link")
        name = item["name"]
        fields = _paths(item["fields"])
        if type(name) is not str or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", name) or name in link_names:
            raise TraceVeilError("invalid_link_name")
        if len(fields) < 2 or any(p not in protected for p in fields):
            raise TraceVeilError("unbound_link_field")
        link_names.add(name)
        links.append(Link(name, fields))
    return Schema(tuple(namespaces), preserve, scan, tuple(links))


def _location(record, path):
    """Find either a literal dotted key or a nested path, rejecting ambiguity."""
    def walk(current, parts):
        if type(current) is not dict:
            return MISSING
        suffix = ".".join(parts)
        direct = (current, suffix) if suffix in current else MISSING
        nested = MISSING
        if len(parts) > 1 and parts[0] in current:
            nested = walk(current[parts[0]], parts[1:])
        if direct is not MISSING and nested is not MISSING:
            raise TraceVeilError("ambiguous_field_path")
        return direct if direct is not MISSING else nested
    return walk(record, path.split("."))


def _get(record, path):
    loc = _location(record, path)
    return MISSING if loc is MISSING else loc[0][loc[1]]


def _placeholder(value, namespace):
    if _typed(value) in namespace.ignore_values or value is None:
        return True
    if type(value) is not str:
        return False
    text = value.strip().lower()
    if not text:
        return True
    try:
        return uuid.UUID(text).int == 0
    except ValueError:
        return False


def _records(records, schema):
    if type(records) is not list:
        raise TraceVeilError("invalid_records")
    for index, record in enumerate(records, 1):
        try:
            _validate_json(record)
            if type(record) is not dict:
                raise TraceVeilError("record_not_object")
            for namespace in schema.namespaces:
                for path in namespace.fields:
                    value = _get(record, path)
                    if value is not MISSING and value is not None and type(value) not in (str, int):
                        raise TraceVeilError("entity_not_string_or_integer")
            for path in schema.preserve_fields:
                _get(record, path)
            for path in schema.scan_text_fields:
                value = _get(record, path)
                if value is not MISSING and value is not None and type(value) is not str:
                    raise TraceVeilError("text_field_not_string")
        except TraceVeilError as exc:
            raise TraceVeilError(exc.code, index) from None


class _Issues:
    def __init__(self, limit):
        self.limit = limit
        self.items = []
        self.counts = Counter()

    def add(self, code, **positions):
        self.counts[code] += 1
        if len(self.items) < self.limit:
            self.items.append({"code": code, **positions})


class _LiteralMatcher:
    """Aho-Corasick existence check, linear in total pattern and text lengths."""

    def __init__(self, tokens):
        self.edges, self.fail, self.found = [{}], [0], [False]
        for token in tokens:
            state = 0
            for char in token:
                if char not in self.edges[state]:
                    self.edges[state][char] = len(self.edges)
                    self.edges.append({})
                    self.fail.append(0)
                    self.found.append(False)
                state = self.edges[state][char]
            self.found[state] = True
        queue = deque(self.edges[0].values())
        while queue:
            state = queue.popleft()
            for char, target in self.edges[state].items():
                fallback = self.fail[state]
                while fallback and char not in self.edges[fallback]:
                    fallback = self.fail[fallback]
                self.fail[target] = self.edges[fallback].get(char, 0)
                self.found[target] |= self.found[self.fail[target]]
                queue.append(target)

    def contains(self, text):
        state = 0
        for char in text:
            while state and char not in self.edges[state]:
                state = self.fail[state]
            state = self.edges[state].get(char, 0)
            if self.found[state]:
                return True
        return False


def verify(before, after, schema, max_issues=100):
    """Check ordered records under a declared renaming contract, locally."""
    if not isinstance(schema, Schema):
        raise TraceVeilError("invalid_schema")
    if type(max_issues) is not int or max_issues < 1:
        raise TraceVeilError("invalid_max_issues")
    _records(before, schema)
    _records(after, schema)
    issues = _Issues(max_issues)
    if len(before) != len(after):
        issues.add("record_count_changed")
    if not before:
        issues.add("empty_input")
    original_entities = set()
    for record in before:
        for namespace in schema.namespaces:
            for path in namespace.fields:
                value = _get(record, path)
                if value is not MISSING and not _placeholder(value, namespace):
                    original_entities.add(_typed(value))
    original_text = {str(v[1]) for v in original_entities}
    matcher = _LiteralMatcher(original_text) if schema.scan_text_fields else None
    paired = list(zip(before, after))
    broken = set()
    namespaces_summary = {}
    for namespace in schema.namespaces:
        observed = sum(_get(record, path) is not MISSING for record in before for path in namespace.fields)
        ignored = sum(
            _placeholder(value, namespace)
            for record in before for path in namespace.fields
            if (value := _get(record, path)) is not MISSING
        )
        if not observed:
            issues.add("namespace_unobserved", namespace=namespace.name)
        forward, reverse = {}, {}
        pairs = []
        bad_sources, bad_aliases = set(), set()
        for index, (source, output) in enumerate(paired, 1):
            for path in namespace.fields:
                first, second = _get(source, path), _get(output, path)
                position = {"record_index": index, "field": path, "namespace": namespace.name}
                if first is MISSING and second is MISSING:
                    continue
                if first is MISSING or second is MISSING:
                    issues.add("field_presence_changed", **position)
                    broken.add((index, path))
                    continue
                a, b = _typed(first), _typed(second)
                if _placeholder(first, namespace):
                    if a != b:
                        issues.add("placeholder_changed", **position)
                        broken.add((index, path))
                    continue
                if _placeholder(second, namespace):
                    issues.add("entity_missing", **position)
                    broken.add((index, path))
                    continue
                if a == b:
                    issues.add("entity_unchanged", **position)
                elif str(second) in original_text:
                    issues.add("entity_value_reused", **position)
                if a in forward and forward[a] != b:
                    issues.add("entity_split", **position)
                    bad_sources.add(a)
                if b in reverse and reverse[b] != a:
                    issues.add("entity_merge", **position)
                    bad_aliases.add(b)
                forward.setdefault(a, b)
                reverse.setdefault(b, a)
                pairs.append((index, path, a, b))
        for index, path, a, b in pairs:
            if a in bad_sources or b in bad_aliases:
                broken.add((index, path))
        namespaces_summary[namespace.name] = {"source_entities": len(forward), "output_entities": len(reverse), "occurrences": len(pairs), "observed_source_occurrences": observed, "ignored_source_occurrences": ignored}
    for index, (source, output) in enumerate(paired, 1):
        for path in schema.preserve_fields:
            a, b = _get(source, path), _get(output, path)
            if a is MISSING and b is MISSING:
                continue
            if a is MISSING or b is MISSING:
                issues.add("field_presence_changed", record_index=index, field=path)
                broken.add((index, path))
            elif _typed(a) != _typed(b):
                issues.add("preserved_field_changed", record_index=index, field=path)
                broken.add((index, path))
        for path in schema.scan_text_fields:
            a, b = _get(source, path), _get(output, path)
            if (a is MISSING) != (b is MISSING):
                issues.add("field_presence_changed", record_index=index, field=path)
            if b is not MISSING and b is not None and matcher.contains(b):
                issues.add("text_residual", record_index=index, field=path)
        for link in schema.links:
            if any((index, path) in broken for path in link.fields):
                issues.add("link_changed", record_index=index, relation=link.name)
    total = sum(issues.counts.values())
    return {
        "format": "traceveil-audit-v1",
        "status": "FAIL" if total else "PASS",
        "before_records": len(before), "after_records": len(after),
        "aligned_records": len(paired),
        "scope": "ordered-records;declared-fields;consistent-renaming;literal-text-residuals",
        "namespaces": namespaces_summary,
        "issue_count": total, "counts": dict(sorted(issues.counts.items())),
        "issues": issues.items, "limited": total > len(issues.items),
    }


def transform(records, schema, key=None):
    """Reference entity-only renaming. Free text is intentionally not changed."""
    if not isinstance(schema, Schema):
        raise TraceVeilError("invalid_schema")
    _records(records, schema)
    if key is None:
        key = secrets.token_bytes(32)
    if type(key) is not bytes or not key:
        raise TraceVeilError("invalid_key")
    output = deepcopy(records)
    for record in output:
        for namespace in schema.namespaces:
            for path in namespace.fields:
                loc = _location(record, path)
                if loc is MISSING:
                    continue
                container, name = loc
                value = container[name]
                if _placeholder(value, namespace):
                    continue
                message = json.dumps([namespace.name, _typed(value)], ensure_ascii=True, separators=(",", ":")).encode("ascii")
                digest = hmac.new(key, message, hashlib.sha256).hexdigest()
                container[name] = f"tv_{namespace.name}_{digest}"
    return output
