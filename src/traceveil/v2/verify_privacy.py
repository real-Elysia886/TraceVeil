"""Independent final-candidate privacy residual verifier (V2-03-06).

Design invariants:
- Constructs the sensitive check set strictly from original ``Source`` inputs
  and explicit ``ManualAnnotation``s without ever reading generator mapping
  tables or intermediate renderer conclusions.
- Scans BOTH raw decoded candidate text (including extra prose, titles, and
  third-party plain text) AND JSON-decoded field values (catching Unicode/JSON
  escapes and values hidden inside newly added fields).
- Applies category-appropriate matching strategies:
  * High-risk secrets & credentials: substring + inner PEM body lines.
  * Usernames, emails, request IDs (len >= 3): catches bare and affixed forms
    (e.g. ``masked_demo_user``) without false positives.
  * IPv4/IPv6 addresses: strict complete address boundaries so ``10.88.0.12``
    never falsely matches ``10.88.0.123``.
  * Low-information short values (short numbers / 1-2 char tokens): compared
    strictly against non-diagnostic structured fields so normal ``line=42`` or
    ``status=504`` are never falsely blocked.
- Re-runs high-risk secret detection on the candidate output to catch newly
  introduced secrets.
- Confirmed residuals emit ``SectionStatus.FAIL`` (which dominates ordinary
  envelope ``REVIEW``); reports contain zero original values or matched strings.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import json
import re
from typing import Any, Collection, Mapping, Sequence

from .candidate_parser import ParsedExternalCandidate
from .contracts import (
    FindingCategory,
    InputKind,
    IssueRef,
    PolicyAction,
    SectionResult,
    SectionStatus,
    Source,
)
from .detect_entities import (
    DEFAULT_REQUEST_FIELDS,
    detect_entities_in_record,
    detect_entities_in_text,
)
from .detect_secrets import (
    detect_high_risk_in_record,
    detect_high_risk_in_text,
    has_unclosed_high_risk_block,
)
from .policy import HIGH_RISK_CATEGORIES, ManualAnnotation

_DIAGNOSTIC_SAFE_FIELDS: frozenset[str] = frozenset(
    {"status", "line", "chain_index", "frame_index"}
)

_USER_SEGMENT_RE = re.compile(
    r"(?:/(?:home|Users)/|[A-Za-z]:(?:\\\\|\\)Users(?:\\\\|\\))([^/\\\s\"'<>|]+)"
)
_CONN_CREDS_RE = re.compile(
    r"://([^/\s\"'<>@:]+):([^/\s\"'<>@]+)@"
)


@dataclass(frozen=True, slots=True)
class _SensitiveTarget:
    """In-memory check target (redacted from repr; never serialized to reports)."""

    value: str = field(repr=False)
    category: FindingCategory
    strategy: str  # "substring" | "domain" | "ipv4" | "ipv6" | "short_structured"
    source: int
    record: int


@dataclass(frozen=True, slots=True)
class PrivacyVerificationResult:
    """Public-safe result of final-candidate residual verification."""

    section: SectionResult
    issues: tuple[IssueRef, ...]
    checked_targets: int
    residual_hits: int
    new_high_risk_hits: int

    @property
    def status(self) -> SectionStatus:
        return self.section.status

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "section": self.section.to_public_dict(),
            "checked_targets": self.checked_targets,
            "residual_hits": self.residual_hits,
            "new_high_risk_hits": self.new_high_risk_hits,
            "issues": [issue.to_public_dict() for issue in self.issues],
        }


def _is_short_low_info(value: str) -> bool:
    if len(value) <= 2:
        return True
    if value.isdigit() and len(value) <= 4:
        return True
    return False


def _strategy_for(category: FindingCategory, value: str) -> str:
    if category in HIGH_RISK_CATEGORIES:
        return "substring"
    if category is FindingCategory.IP_ADDRESS:
        return "ipv6" if ":" in value else "ipv4"
    if category is FindingCategory.HOST:
        return "domain"
    if _is_short_low_info(value):
        return "short_structured"
    return "substring"


def _add_target(
    targets: list[_SensitiveTarget],
    seen: set[tuple[str, str]],
    *,
    value: str,
    category: FindingCategory,
    source: int,
    record: int,
    strategy_override: str | None = None,
) -> None:
    cleaned = value.strip()
    if not cleaned:
        return
    if cleaned.lower() in {"[removed]", "[redacted]", "null", "none"}:
        return
    strategy = strategy_override or _strategy_for(category, cleaned)
    key = (cleaned, strategy)
    if key in seen:
        return
    seen.add(key)
    targets.append(
        _SensitiveTarget(
            value=cleaned,
            category=category,
            strategy=strategy,
            source=source,
            record=record,
        )
    )


def _extract_targets_from_sources(
    sources: Sequence[Source],
    *,
    manual_annotations: Sequence[ManualAnnotation] = (),
    request_fields: Collection[str] = DEFAULT_REQUEST_FIELDS,
    allowed_basenames: Collection[str] = (),
) -> tuple[list[_SensitiveTarget], bool]:
    """Independently derive check targets from raw sources and manual annotations.

    Returns (targets, has_unclosed_source_block).
    """
    targets: list[_SensitiveTarget] = []
    seen: set[tuple[str, str]] = set()
    has_unclosed = False
    source_map = {src.source_id: src for src in sources}

    for src in sources:
        text = src.raw_text
        if not text:
            continue

        # Run record-level detection on JSONL sources so explicit request_id/req fields are caught.
        lines = text.splitlines()
        used_jsonl = False
        if src.declared_kind is InputKind.REQUEST_JSONL:
            parsed_lines: list[tuple[int, str, dict[str, Any]]] = []
            all_dict = True
            for line_no, line in enumerate(lines, 1):
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except ValueError:
                    all_dict = False
                    break
                if type(obj) is not dict:
                    all_dict = False
                    break
                parsed_lines.append((line_no, line, obj))
            if all_dict and parsed_lines:
                used_jsonl = True
                for rec_idx, (line_no, line, obj) in enumerate(parsed_lines, 1):
                    sec_hits = detect_high_risk_in_record(
                        obj, line, source=src.source_id, record=rec_idx, line=line_no
                    )
                    if has_unclosed_high_risk_block(sec_hits):
                        has_unclosed = True
                    ent_hits = detect_entities_in_record(
                        obj,
                        line,
                        source=src.source_id,
                        record=rec_idx,
                        line=line_no,
                        request_fields=request_fields,
                        allowed_basenames=allowed_basenames,
                    )
                    for hit in sec_hits + ent_hits:
                        _collect_finding_targets(hit, line, targets, seen)
                    # Also decode any JSON-escaped string values for restricted/request/path keys.
                    for key, val in obj.items():
                        if type(val) is str and key in request_fields:
                            _add_target(
                                targets,
                                seen,
                                value=val,
                                category=FindingCategory.REQUEST_ID,
                                source=src.source_id,
                                record=rec_idx,
                            )
                        elif type(val) is int and key in request_fields:
                            _add_target(
                                targets,
                                seen,
                                value=str(val),
                                category=FindingCategory.REQUEST_ID,
                                source=src.source_id,
                                record=rec_idx,
                                strategy_override="short_structured",
                            )

        if not used_jsonl:
            sec_hits = detect_high_risk_in_text(text, source=src.source_id, record=1)
            if has_unclosed_high_risk_block(sec_hits):
                has_unclosed = True
            ent_hits = detect_entities_in_text(
                text,
                source=src.source_id,
                record=1,
                allowed_basenames=allowed_basenames,
            )
            for hit in sec_hits + ent_hits:
                _collect_finding_targets(hit, text, targets, seen)

    # Add explicit manual annotations marked REMOVE or ALIAS.
    for ann in manual_annotations:
        if ann.action not in (PolicyAction.REMOVE, PolicyAction.ALIAS):
            continue
        src_obj = source_map.get(ann.location.source)
        if src_obj is None or ann.location.span is None:
            continue
        s, e = ann.location.span.start, ann.location.span.end
        if 0 <= s < e <= len(src_obj.raw_text):
            snippet = src_obj.raw_text[s:e]
            _add_target(
                targets,
                seen,
                value=snippet,
                category=ann.category,
                source=ann.location.source,
                record=ann.location.record,
            )

    return targets, has_unclosed


def _collect_finding_targets(
    hit: Any,
    backing_text: str,
    targets: list[_SensitiveTarget],
    seen: set[tuple[str, str]],
) -> None:
    if hit.suggested_action is PolicyAction.KEEP:
        return
    span = hit.location.span
    if span is None:
        return
    raw_slice = backing_text[span.start : span.end]
    if not raw_slice:
        return

    # Decode JSON escape sequences if this came from a JSON string literal.
    decoded_variants = [raw_slice]
    if "\\" in raw_slice:
        try:
            unescaped = json.loads(f'"{raw_slice}"')
            if type(unescaped) is str and unescaped != raw_slice:
                decoded_variants.append(unescaped)
        except ValueError:
            pass

    for variant in decoded_variants:
        _add_target(
            targets,
            seen,
            value=variant,
            category=hit.category,
            source=hit.location.source,
            record=hit.location.record,
        )
        # Extract username component from local OS path prefixes (e.g. /home/demo_user/ -> demo_user).
        if hit.category is FindingCategory.PATH_PREFIX:
            for m in _USER_SEGMENT_RE.finditer(variant):
                username = m.group(1)
                if len(username) >= 3:
                    _add_target(
                        targets,
                        seen,
                        value=username,
                        category=FindingCategory.USER_IDENTITY,
                        source=hit.location.source,
                        record=hit.location.record,
                        strategy_override="substring",
                    )
        # Extract inner body lines from PEM blocks so partial key leaks are caught too.
        if hit.category in (FindingCategory.PRIVATE_KEY, FindingCategory.UNCLOSED_BLOCK):
            for pem_line in variant.splitlines():
                stripped = pem_line.strip()
                if len(stripped) >= 8 and not stripped.startswith("-----"):
                    _add_target(
                        targets,
                        seen,
                        value=stripped,
                        category=FindingCategory.PRIVATE_KEY,
                        source=hit.location.source,
                        record=hit.location.record,
                        strategy_override="substring",
                    )
        # Extract embedded password from connection strings so partial credential leak is caught.
        if hit.category is FindingCategory.CONNECTION_STRING:
            for cm in _CONN_CREDS_RE.finditer(variant):
                pwd = cm.group(2)
                if len(pwd) >= 3:
                    _add_target(
                        targets,
                        seen,
                        value=pwd,
                        category=FindingCategory.CREDENTIAL,
                        source=hit.location.source,
                        record=hit.location.record,
                        strategy_override="substring",
                    )


class _TargetAutomaton:
    """Linear-time Aho-Corasick multi-pattern prefilter for residual scanning."""

    __slots__ = ("_edges", "_fail", "_out", "_targets")

    def __init__(self, targets: Sequence[_SensitiveTarget]) -> None:
        self._targets = tuple(targets)
        edges: list[dict[str, int]] = [{}]
        fail: list[int] = [0]
        out: list[list[int]] = [[]]

        for idx, target in enumerate(self._targets):
            state = 0
            for ch in target.value:
                nxt = edges[state].get(ch)
                if nxt is None:
                    nxt = len(edges)
                    edges[state][ch] = nxt
                    edges.append({})
                    fail.append(0)
                    out.append([])
                state = nxt
            out[state].append(idx)

        queue: deque[int] = deque()
        for nxt in edges[0].values():
            queue.append(nxt)

        while queue:
            cur = queue.popleft()
            for ch, nxt in edges[cur].items():
                queue.append(nxt)
                fb = fail[cur]
                while fb and ch not in edges[fb]:
                    fb = fail[fb]
                fail[nxt] = edges[fb].get(ch, 0)
                if out[fail[nxt]]:
                    out[nxt].extend(out[fail[nxt]])

        self._edges = edges
        self._fail = fail
        self._out = out

    def match_indices(self, text: str) -> list[int]:
        if not text or not self._targets:
            return []
        edges = self._edges
        fail = self._fail
        out = self._out
        state = 0
        raw_hits: set[int] = set()
        for ch in text:
            while state and ch not in edges[state]:
                state = fail[state]
            state = edges[state].get(ch, 0)
            if out[state]:
                raw_hits.update(out[state])
        if not raw_hits:
            return []
        # Verify exact boundary rules (ipv4/ipv6/domain) only on automaton hits.
        confirmed: list[int] = []
        for idx in sorted(raw_hits):
            target = self._targets[idx]
            if target.strategy == "substring" or _matches_in_text(target, text):
                confirmed.append(idx)
        return confirmed


def _matches_in_text(target: _SensitiveTarget, text: str) -> bool:
    if not text:
        return False
    val = target.value
    if target.strategy == "substring":
        return val in text
    if target.strategy == "ipv4":
        pattern = re.compile(rf"(?<![0-9A-Za-z.]){re.escape(val)}(?![0-9A-Za-z.])")
        return pattern.search(text) is not None
    if target.strategy == "ipv6":
        pattern = re.compile(rf"(?<![0-9A-Fa-f:]){re.escape(val)}(?![0-9A-Fa-f:])")
        return pattern.search(text) is not None
    if target.strategy == "domain":
        pattern = re.compile(rf"(?<![A-Za-z0-9-]){re.escape(val)}(?![A-Za-z0-9-])")
        return pattern.search(text) is not None
    return False


def _iter_decoded_strings(value: Any) -> list[str]:
    found: list[str] = []
    if type(value) is str:
        found.append(value)
    elif isinstance(value, (list, tuple)):
        for item in value:
            found.extend(_iter_decoded_strings(item))
    elif isinstance(value, Mapping):
        for k, v in value.items():
            if type(k) is str:
                found.append(k)
            found.extend(_iter_decoded_strings(v))
    return found


def _iter_non_diagnostic_field_values(fields: Mapping[str, Any]) -> list[tuple[str, Any]]:
    pairs: list[tuple[str, Any]] = []
    for k, v in fields.items():
        if k in _DIAGNOSTIC_SAFE_FIELDS:
            continue
        pairs.append((k, v))
    return pairs


def verify_privacy_residuals(
    sources: Sequence[Source],
    parsed_candidate: ParsedExternalCandidate,
    *,
    manual_annotations: Sequence[ManualAnnotation] = (),
    request_fields: Collection[str] = DEFAULT_REQUEST_FIELDS,
    allowed_basenames: Collection[str] = (),
    extra_targets: Sequence[tuple[str, FindingCategory]] = (),
) -> PrivacyVerificationResult:
    """Verify final candidate bytes & decoded fields contain zero original-value residuals."""
    if parsed_candidate.status is SectionStatus.ERROR or parsed_candidate.raw_text is None:
        issue = IssueRef(code="candidate_unreadable", section="privacy", severity="error")
        return PrivacyVerificationResult(
            section=SectionResult(
                name="privacy",
                status=SectionStatus.ERROR,
                reason_codes=("candidate_unreadable",),
                checked_count=0,
                issue_count=1,
            ),
            issues=(issue,),
            checked_targets=0,
            residual_hits=0,
            new_high_risk_hits=0,
        )

    if not sources or all(not src.raw_text.strip() for src in sources) or not parsed_candidate.raw_text.strip():
        issue = IssueRef(code="insufficient_privacy_evidence", section="privacy", severity="review")
        return PrivacyVerificationResult(
            section=SectionResult(
                name="privacy",
                status=SectionStatus.REVIEW,
                reason_codes=("insufficient_privacy_evidence",),
                checked_count=0,
                issue_count=1,
            ),
            issues=(issue,),
            checked_targets=0,
            residual_hits=0,
            new_high_risk_hits=0,
        )

    targets, has_unclosed_source = _extract_targets_from_sources(
        sources,
        manual_annotations=manual_annotations,
        request_fields=request_fields,
        allowed_basenames=allowed_basenames,
    )
    seen = {(t.value, t.strategy) for t in targets}
    for raw_val, cat in extra_targets:
        _add_target(targets, seen, value=raw_val, category=cat, source=1, record=1)

    issues: list[IssueRef] = []
    residual_hits = 0
    new_high_risk_hits = 0
    raw_text = parsed_candidate.raw_text

    text_targets = [t for t in targets if t.strategy != "short_structured"]
    short_target_map: dict[str, list[_SensitiveTarget]] = {}
    for t in targets:
        if t.strategy == "short_structured":
            short_target_map.setdefault(t.value, []).append(t)

    automaton = _TargetAutomaton(text_targets)

    # 1. Single linear pass over raw candidate text (covers titles, extra prose, markdown fences, third-party text).
    raw_matched_indices = set(automaton.match_indices(raw_text))
    for idx in sorted(raw_matched_indices):
        target = text_targets[idx]
        residual_hits += 1
        issues.append(
            IssueRef(
                code="original_value_residual",
                section="privacy",
                severity="fail",
                source=target.source,
                record=target.record,
                category=target.category,
                rule_id=f"residual.{target.strategy}",
            )
        )

    # 2. Scan decoded question and decoded record fields (catches JSON \u escapes & short structured fields).
    question_text = parsed_candidate.question or ""
    if question_text and text_targets and ("\\" in raw_text or question_text not in raw_text):
        for idx in automaton.match_indices(question_text):
            if idx not in raw_matched_indices:
                target = text_targets[idx]
                residual_hits += 1
                issues.append(
                    IssueRef(
                        code="decoded_question_residual",
                        section="privacy",
                        severity="fail",
                        source=target.source,
                        record=target.record,
                        category=target.category,
                        rule_id=f"residual.{target.strategy}",
                    )
                )

    for rec in parsed_candidate.records:
        if short_target_map:
            non_diag_pairs = _iter_non_diagnostic_field_values(rec.fields)
            hit_short: set[int] = set()
            for _fname, fval in non_diag_pairs:
                if fval is None or type(fval) is bool:
                    continue
                matched_list = short_target_map.get(str(fval))
                if matched_list:
                    for target in matched_list:
                        tid = id(target)
                        if tid in hit_short:
                            continue
                        hit_short.add(tid)
                        residual_hits += 1
                        issues.append(
                            IssueRef(
                                code="structured_short_residual",
                                section="privacy",
                                severity="fail",
                                source=rec.source,
                                record=rec.record,
                                line=rec.line_number,
                                category=target.category,
                                rule_id="residual.short_structured",
                            )
                        )
        # Only inspect decoded strings when raw_line contains a JSON escape backslash;
        # without '\', every decoded string already appears verbatim in raw_text.
        if text_targets and "\\" in rec.raw_line:
            decoded_joined = "\n".join(_iter_decoded_strings(rec.fields))
            for idx in automaton.match_indices(decoded_joined):
                if idx not in raw_matched_indices:
                    target = text_targets[idx]
                    residual_hits += 1
                    issues.append(
                        IssueRef(
                            code="decoded_field_residual",
                            section="privacy",
                            severity="fail",
                            source=rec.source,
                            record=rec.record,
                            line=rec.line_number,
                            category=target.category,
                            rule_id=f"residual.{target.strategy}",
                        )
                    )

    # 3. Independently re-detect any high-risk secrets present in the final candidate output!
    output_secret_hits = list(detect_high_risk_in_text(raw_text, source=1, record=1))
    for rec in parsed_candidate.records:
        if "\\" in rec.raw_line:
            for _fname, fval in rec.fields.items():
                if type(fval) is str:
                    output_secret_hits.extend(
                        detect_high_risk_in_text(
                            fval,
                            source=rec.source,
                            record=rec.record,
                            base_line=rec.line_number,
                        )
                    )
        # Direct authorization field value check in decoded record (catches non-[REMOVED] values).
        if "authorization" in rec.fields:
            auth_val = rec.fields["authorization"]
            if type(auth_val) is str and auth_val.strip().lower() not in {"[removed]", "[redacted]", ""}:
                new_high_risk_hits += 1
                issues.append(
                    IssueRef(
                        code="output_high_risk_detected",
                        section="privacy",
                        severity="fail",
                        source=rec.source,
                        record=rec.record,
                        line=rec.line_number,
                        category=FindingCategory.AUTH_HEADER,
                        rule_id="output.auth_field",
                    )
                )

    if question_text and ("\\" in raw_text or question_text not in raw_text):
        output_secret_hits.extend(detect_high_risk_in_text(question_text, source=1, record=1))

    output_unclosed = False
    seen_out_hits: set[tuple[int, int, str, FindingCategory]] = set()
    for hit in output_secret_hits:
        if hit.suggested_action is PolicyAction.REVIEW or hit.category is FindingCategory.UNCLOSED_BLOCK:
            output_unclosed = True
            issues.append(
                IssueRef(
                    code="output_unclosed_high_risk_block",
                    section="privacy",
                    severity="review",
                    source=hit.location.source,
                    record=hit.location.record,
                    line=hit.location.line,
                    category=hit.category,
                    rule_id=hit.rule_id,
                )
            )
            continue
        sig = (hit.location.source, hit.location.record, hit.rule_id, hit.category)
        if sig in seen_out_hits:
            continue
        seen_out_hits.add(sig)
        new_high_risk_hits += 1
        issues.append(
            IssueRef(
                code="output_high_risk_detected",
                section="privacy",
                severity="fail",
                source=hit.location.source,
                record=hit.location.record,
                line=hit.location.line,
                category=hit.category,
                rule_id=hit.rule_id,
            )
        )

    if has_unclosed_source and residual_hits == 0 and new_high_risk_hits == 0:
        issues.append(
            IssueRef(
                code="source_unclosed_high_risk_block",
                section="privacy",
                severity="review",
                category=FindingCategory.UNCLOSED_BLOCK,
            )
        )

    # Determine final privacy verdict: confirmed residual/secret FAIL strictly beats REVIEW.
    if residual_hits > 0 or new_high_risk_hits > 0:
        status = SectionStatus.FAIL
    elif output_unclosed or has_unclosed_source:
        status = SectionStatus.REVIEW
    else:
        status = SectionStatus.PASS

    reason_codes = tuple(dict.fromkeys(i.code for i in issues)) if issues else ("zero_residuals",)
    section = SectionResult(
        name="privacy",
        status=status,
        reason_codes=reason_codes,
        checked_count=len(targets) + len(parsed_candidate.records),
        issue_count=len(issues),
    )
    return PrivacyVerificationResult(
        section=section,
        issues=tuple(issues),
        checked_targets=len(targets),
        residual_hits=residual_hits,
        new_high_risk_hits=new_high_risk_hits,
    )
