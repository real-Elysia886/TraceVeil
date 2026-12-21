"""Deterministic overlap resolution and manual annotation policy engine (V2-03-01).

Design invariants:
- Order-invariant: any permutation of input findings and manual annotations
  produces an identical, non-overlapping ``PolicyPlan`` (guaranteed zero
  cross-writes when rendered back-to-front).
- Full ``REMOVE`` dominates contained ``ALIAS`` and ``KEEP`` hits (e.g., a
  connection string containing an email and password is removed as one span).
- Non-containment partial overlaps across conflicting actions (or partially
  overlapping distinct aliases) cannot be safely auto-merged and escalate to
  ``PolicyAction.REVIEW`` with explicit conflict reason codes.
- Manual annotations are strictly monotonic: users can add protection or remove
  uncovered segments, and can NEVER downgrade credentials/high-risk items to
  ``KEEP`` or weaker protection.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Sequence

from .contracts import (
    ContractError,
    Decision,
    Finding,
    FindingCategory,
    IssueRef,
    Location,
    PolicyAction,
    SectionStatus,
    TextSpan,
)

HIGH_RISK_CATEGORIES: frozenset[FindingCategory] = frozenset(
    {
        FindingCategory.CREDENTIAL,
        FindingCategory.SECRET,
        FindingCategory.AUTH_HEADER,
        FindingCategory.PRIVATE_KEY,
        FindingCategory.CONNECTION_STRING,
        FindingCategory.UNCLOSED_BLOCK,
    }
)

_ACTION_STRENGTH: dict[PolicyAction, int] = {
    PolicyAction.KEEP: 0,
    PolicyAction.ALIAS: 1,
    PolicyAction.REMOVE: 2,
    PolicyAction.REVIEW: 3,
}

_CATEGORY_PRIORITY: dict[FindingCategory, int] = {
    FindingCategory.UNCLOSED_BLOCK: 100,
    FindingCategory.PRIVATE_KEY: 95,
    FindingCategory.CONNECTION_STRING: 90,
    FindingCategory.AUTH_HEADER: 85,
    FindingCategory.CREDENTIAL: 80,
    FindingCategory.SECRET: 75,
    FindingCategory.EMAIL: 60,
    FindingCategory.PATH_PREFIX: 55,
    FindingCategory.USER_IDENTITY: 50,
    FindingCategory.IP_ADDRESS: 45,
    FindingCategory.HOST: 40,
    FindingCategory.REQUEST_ID: 35,
    FindingCategory.FILENAME: 30,
    FindingCategory.UNCOVERED_TEXT: 20,
    FindingCategory.UNKNOWN: 10,
}


@dataclass(frozen=True, slots=True)
class ManualAnnotation:
    """Explicit user protection request; strictly monotonic (can only increase protection)."""

    location: Location
    action: PolicyAction
    category: FindingCategory = FindingCategory.UNKNOWN
    rule_id: str = "manual.override"

    def __post_init__(self) -> None:
        if not isinstance(self.location, Location) or self.location.span is None:
            raise ContractError("invalid_span")
        if not isinstance(self.action, PolicyAction):
            raise ContractError("invalid_policy_action")
        if not isinstance(self.category, FindingCategory):
            raise ContractError("invalid_finding_category")


@dataclass(frozen=True, slots=True)
class _SpanItem:
    source: int
    record: int
    line: int | None
    start: int
    end: int
    action: PolicyAction
    category: FindingCategory
    rule_id: str
    manual: bool


@dataclass(frozen=True, slots=True)
class PolicyPlan:
    """Immutable, non-overlapping policy plan ready for projection/rendering."""

    status: SectionStatus
    decisions: tuple[Decision, ...]
    issues: tuple[IssueRef, ...]
    reason_codes: tuple[str, ...]

    def to_public_dict(self) -> dict[str, object]:
        return {
            "status": str(self.status),
            "decision_count": len(self.decisions),
            "decisions": [d.to_public_dict() for d in self.decisions],
            "reason_codes": list(self.reason_codes),
            "issues": [i.to_public_dict() for i in self.issues],
        }


def _spans_overlap(a: _SpanItem, b: _SpanItem) -> bool:
    return max(a.start, b.start) < min(a.end, b.end)


def _canonical_item_key(item: _SpanItem) -> tuple[object, ...]:
    return (
        item.source,
        item.record,
        item.start,
        -item.end,
        -_ACTION_STRENGTH[item.action],
        -_CATEGORY_PRIORITY.get(item.category, 0),
        str(item.category),
        item.rule_id,
        item.manual,
    )


def _dedupe_codes(issues: Sequence[IssueRef]) -> tuple[str, ...]:
    seen: list[str] = []
    for item in issues:
        if item.code not in seen:
            seen.append(item.code)
    return tuple(seen)


def _bounds_for(
    source: int,
    record: int,
    source_lengths: Mapping[int | tuple[int, int], int] | None,
) -> int | None:
    if source_lengths is None:
        return None
    if (source, record) in source_lengths:
        return source_lengths[(source, record)]
    if source in source_lengths:
        return source_lengths[source]
    return None


def _pick_dominant_category(items: Sequence[_SpanItem], action: PolicyAction) -> FindingCategory:
    matching = [it for it in items if it.action is action]
    pool = matching if matching else list(items)
    best = max(
        pool,
        key=lambda it: (
            _CATEGORY_PRIORITY.get(it.category, 0),
            it.end - it.start,
            -it.start,
            str(it.category),
        ),
    )
    return best.category


def _covers_interval(covering: Sequence[tuple[int, int]], start: int, end: int) -> bool:
    """Return True if the union of half-open intervals completely covers [start, end)."""
    if not covering:
        return False
    intervals = sorted(covering)
    cursor = start
    for s, e in intervals:
        if e <= cursor:
            continue
        if s > cursor:
            return False
        cursor = max(cursor, e)
        if cursor >= end:
            return True
    return cursor >= end


def _resolve_component(
    component: Sequence[_SpanItem],
    issues: list[IssueRef],
) -> tuple[Location, PolicyAction, FindingCategory, tuple[str, ...], str, bool]:
    """Deterministically resolve one connected overlapping component."""
    min_start = min(it.start for it in component)
    max_end = max(it.end for it in component)
    source = component[0].source
    record = component[0].record
    lines = [it.line for it in component if it.line is not None]
    line = min(lines) if lines else None
    loc = Location(source=source, record=record, line=line, span=TextSpan(start=min_start, end=max_end))
    rule_ids = tuple(sorted({it.rule_id for it in component}))
    any_manual = any(it.manual for it in component)

    if len(component) == 1:
        only = component[0]
        if only.action is PolicyAction.REVIEW:
            issues.append(
                IssueRef(
                    code="finding_requires_review",
                    section="coverage",
                    severity="review",
                    source=source,
                    record=record,
                    line=line,
                    span=loc.span,
                    category=only.category,
                    rule_id=only.rule_id,
                )
            )
            return loc, PolicyAction.REVIEW, only.category, rule_ids, "review_required", only.manual
        reason = (
            "manual_remove_uncovered"
            if only.manual and only.category is FindingCategory.UNCOVERED_TEXT and only.action is PolicyAction.REMOVE
            else ("manual_protection" if only.manual else f"auto_{only.action}")
        )
        return loc, only.action, only.category, rule_ids, reason, only.manual

    actions = {it.action for it in component}

    # 1. Any explicit REVIEW (e.g. unclosed PEM block) forces component to REVIEW.
    if PolicyAction.REVIEW in actions:
        cat = _pick_dominant_category(component, PolicyAction.REVIEW)
        issues.append(
            IssueRef(
                code="unclosed_or_review_overlap",
                section="coverage",
                severity="review",
                source=source,
                record=record,
                line=line,
                span=loc.span,
                category=cat,
                rule_id=rule_ids[0],
            )
        )
        return loc, PolicyAction.REVIEW, cat, rule_ids, "review_required", any_manual

    # 2. All items share the same action.
    if actions == {PolicyAction.REMOVE}:
        cat = _pick_dominant_category(component, PolicyAction.REMOVE)
        return loc, PolicyAction.REMOVE, cat, rule_ids, "merged_remove", any_manual

    if actions == {PolicyAction.KEEP}:
        cat = _pick_dominant_category(component, PolicyAction.KEEP)
        return loc, PolicyAction.KEEP, cat, rule_ids, "merged_keep", any_manual

    if actions == {PolicyAction.ALIAS}:
        # Safe only when one outer span contains all other spans (e.g. EMAIL containing HOST)
        # or all items cover the exact same span (e.g. duplicate detector hit).
        enclosing = [it for it in component if it.start == min_start and it.end == max_end]
        if enclosing:
            cat = _pick_dominant_category(enclosing, PolicyAction.ALIAS)
            return loc, PolicyAction.ALIAS, cat, rule_ids, "containment_outer_alias", any_manual
        cat = _pick_dominant_category(component, PolicyAction.ALIAS)
        issues.append(
            IssueRef(
                code="overlap_conflict_review",
                section="coverage",
                severity="review",
                source=source,
                record=record,
                line=line,
                span=loc.span,
                category=cat,
                rule_id=rule_ids[0],
            )
        )
        return loc, PolicyAction.REVIEW, cat, rule_ids, "partial_alias_conflict", any_manual

    # 3. Mixed actions with REMOVE present: REMOVE dominates ONLY when REMOVE spans
    # completely cover [min_start, max_end) (full containment), or when remaining
    # items are strictly contained by REMOVE spans.
    if PolicyAction.REMOVE in actions:
        remove_intervals = [(it.start, it.end) for it in component if it.action is PolicyAction.REMOVE]
        if _covers_interval(remove_intervals, min_start, max_end):
            cat = _pick_dominant_category(component, PolicyAction.REMOVE)
            return loc, PolicyAction.REMOVE, cat, rule_ids, "remove_dominates_contained", any_manual
        # Partial non-containment overlap between REMOVE and ALIAS/KEEP -> conflict review.
        cat = _pick_dominant_category(component, PolicyAction.REMOVE)
        issues.append(
            IssueRef(
                code="overlap_conflict_review",
                section="coverage",
                severity="review",
                source=source,
                record=record,
                line=line,
                span=loc.span,
                category=cat,
                rule_id=rule_ids[0],
            )
        )
        return loc, PolicyAction.REVIEW, cat, rule_ids, "non_containment_conflict", any_manual

    # 4. Mixed ALIAS and KEEP only: ALIAS dominates if an ALIAS span encloses the full component.
    alias_enclosing = [
        it
        for it in component
        if it.action is PolicyAction.ALIAS and it.start == min_start and it.end == max_end
    ]
    if alias_enclosing:
        cat = _pick_dominant_category(alias_enclosing, PolicyAction.ALIAS)
        return loc, PolicyAction.ALIAS, cat, rule_ids, "alias_dominates_keep", any_manual

    cat = _pick_dominant_category(component, PolicyAction.ALIAS)
    issues.append(
        IssueRef(
            code="overlap_conflict_review",
            section="coverage",
            severity="review",
            source=source,
            record=record,
            line=line,
            span=loc.span,
            category=cat,
            rule_id=rule_ids[0],
        )
    )
    return loc, PolicyAction.REVIEW, cat, rule_ids, "non_containment_conflict", any_manual


def resolve_policy(
    findings: Sequence[Finding],
    *,
    manual_annotations: Sequence[ManualAnnotation] = (),
    source_lengths: Mapping[int | tuple[int, int], int] | None = None,
    _include_decisions: bool = True,
) -> PolicyPlan:
    """Resolve findings and manual annotations into an order-invariant non-overlapping plan."""
    if not manual_annotations:
        # A large share of normal requests has independent, non-overlapping
        # findings. Validate that shape once and construct its one-item
        # decisions directly, while leaving every uncertain case to the full
        # component resolver below.
        fast_findings = tuple(findings)
        if not fast_findings:
            return PolicyPlan(
                status=SectionStatus.PASS,
                decisions=(),
                issues=(),
                reason_codes=("policy_resolved",),
            )

        ordered: list[tuple[int, int, int, int, Finding]] = []
        fast_path = True
        for finding in fast_findings:
            location = finding.location
            span = location.span
            if span is None or finding.suggested_action is PolicyAction.REVIEW:
                fast_path = False
                break
            limit = _bounds_for(location.source, location.record, source_lengths)
            if limit is not None and span.end > limit:
                fast_path = False
                break
            ordered.append((location.source, location.record, span.start, span.end, finding))

        if fast_path:
            ordered.sort(key=lambda item: (item[0], item[1], item[2]))
            previous_key: tuple[int, int] | None = None
            maximum_end = -1
            for source, record, start, end, _finding in ordered:
                key = (source, record)
                if key != previous_key:
                    previous_key = key
                    maximum_end = end
                elif start < maximum_end:
                    # Track the farthest end, not merely the preceding span's
                    # end, so nested intervals also force the general resolver.
                    fast_path = False
                    break
                else:
                    maximum_end = max(maximum_end, end)

        if fast_path:
            if not _include_decisions:
                return PolicyPlan(
                    status=SectionStatus.PASS,
                    decisions=(),
                    issues=(),
                    reason_codes=("policy_resolved",),
                )
            decisions: list[Decision] = []
            for index, (source, record, start, end, finding) in enumerate(ordered, 1):
                original_location = finding.location
                # _resolve_component always normalizes the public span and
                # discards parser-only raw offsets, even for singleton items.
                location = Location(
                    source=source,
                    record=record,
                    line=original_location.line,
                    span=TextSpan(start=start, end=end),
                )
                decisions.append(
                    Decision(
                        decision_id=f"DEC-{source}-{record}-{index:04d}",
                        location=location,
                        action=finding.suggested_action,
                        category=finding.category,
                        rule_ids=(finding.rule_id,),
                        reason_code=f"auto_{finding.suggested_action}",
                        manual=False,
                    )
                )
            return PolicyPlan(
                status=SectionStatus.PASS,
                decisions=tuple(decisions),
                issues=(),
                reason_codes=("policy_resolved",),
            )

        # Reuse the exact materialized sequence in the original path. This
        # also preserves behavior for iterable inputs supplied despite the
        # Sequence annotation.
        findings = fast_findings

    issues: list[IssueRef] = []
    auto_items: list[_SpanItem] = []

    for f in findings:
        if f.location.span is None:
            issues.append(
                IssueRef(
                    code="missing_finding_span",
                    section="coverage",
                    severity="review",
                    source=f.location.source,
                    record=f.location.record,
                    line=f.location.line,
                    category=f.category,
                    rule_id=f.rule_id,
                )
            )
            continue
        span = f.location.span
        limit = _bounds_for(f.location.source, f.location.record, source_lengths)
        if limit is not None and span.end > limit:
            issues.append(
                IssueRef(
                    code="span_out_of_bounds",
                    section="coverage",
                    severity="review",
                    source=f.location.source,
                    record=f.location.record,
                    line=f.location.line,
                    span=span,
                    category=f.category,
                    rule_id=f.rule_id,
                )
            )
            continue
        auto_items.append(
            _SpanItem(
                source=f.location.source,
                record=f.location.record,
                line=f.location.line,
                start=span.start,
                end=span.end,
                action=f.suggested_action,
                category=f.category,
                rule_id=f.rule_id,
                manual=False,
            )
        )

    # Validate manual annotations strictly against monotonicity and bounds.
    accepted_manual: list[_SpanItem] = []
    for ann in manual_annotations:
        span = ann.location.span
        assert span is not None
        limit = _bounds_for(ann.location.source, ann.location.record, source_lengths)
        if limit is not None and span.end > limit:
            issues.append(
                IssueRef(
                    code="span_out_of_bounds",
                    section="coverage",
                    severity="review",
                    source=ann.location.source,
                    record=ann.location.record,
                    line=ann.location.line,
                    span=span,
                    category=ann.category,
                    rule_id=ann.rule_id,
                )
            )
            continue

        candidate = _SpanItem(
            source=ann.location.source,
            record=ann.location.record,
            line=ann.location.line,
            start=span.start,
            end=span.end,
            action=ann.action,
            category=ann.category,
            rule_id=ann.rule_id,
            manual=True,
        )

        # Manual annotations can NEVER weaken protection on overlapping auto findings,
        # and can NEVER mark any credential/high-risk item as KEEP or ALIAS.
        overlapping_auto = [
            it
            for it in auto_items
            if it.source == candidate.source
            and it.record == candidate.record
            and _spans_overlap(it, candidate)
        ]
        downgrade_high_risk = any(
            it.category in HIGH_RISK_CATEGORIES
            and _ACTION_STRENGTH[candidate.action] < _ACTION_STRENGTH[it.action]
            for it in overlapping_auto
        )
        if downgrade_high_risk or (
            candidate.category in HIGH_RISK_CATEGORIES and candidate.action is PolicyAction.KEEP
        ):
            issues.append(
                IssueRef(
                    code="manual_credential_keep_forbidden",
                    section="privacy",
                    severity="review",
                    source=candidate.source,
                    record=candidate.record,
                    line=candidate.line,
                    span=span,
                    category=candidate.category,
                    rule_id=candidate.rule_id,
                )
            )
            continue

        downgrade_general = any(
            _ACTION_STRENGTH[candidate.action] < _ACTION_STRENGTH[it.action]
            for it in overlapping_auto
        )
        if downgrade_general:
            issues.append(
                IssueRef(
                    code="manual_downgrade_rejected",
                    section="privacy",
                    severity="review",
                    source=candidate.source,
                    record=candidate.record,
                    line=candidate.line,
                    span=span,
                    category=candidate.category,
                    rule_id=candidate.rule_id,
                )
            )
            continue

        # Manual KEEP on an uncovered or unrecognized region does not add protection.
        if candidate.action is PolicyAction.KEEP and not overlapping_auto:
            issues.append(
                IssueRef(
                    code="manual_keep_unprotected_rejected",
                    section="privacy",
                    severity="review",
                    source=candidate.source,
                    record=candidate.record,
                    line=candidate.line,
                    span=span,
                    category=candidate.category,
                    rule_id=candidate.rule_id,
                )
            )
            continue

        accepted_manual.append(candidate)

    all_items = sorted(auto_items + accepted_manual, key=_canonical_item_key)

    # Partition by (source, record) and cluster overlapping spans into connected components.
    grouped: dict[tuple[int, int], list[_SpanItem]] = {}
    for item in all_items:
        grouped.setdefault((item.source, item.record), []).append(item)

    decisions: list[Decision] = []
    decision_counter = 0

    for key in sorted(grouped):
        bucket = grouped[key]
        components: list[list[_SpanItem]] = []
        current_comp: list[_SpanItem] = []
        current_max_end = -1
        for item in bucket:
            if not current_comp:
                current_comp = [item]
                current_max_end = item.end
            elif item.start < current_max_end:
                # Strictly overlapping half-open spans (adjacent item.start == current_max_end stays separate!).
                current_comp.append(item)
                current_max_end = max(current_max_end, item.end)
            else:
                components.append(current_comp)
                current_comp = [item]
                current_max_end = item.end
        if current_comp:
            components.append(current_comp)

        for comp in components:
            loc, action, cat, rule_ids, reason_code, is_manual = _resolve_component(comp, issues)
            if _include_decisions:
                decision_counter += 1
                decisions.append(
                    Decision(
                        decision_id=f"DEC-{loc.source}-{loc.record}-{decision_counter:04d}",
                        location=loc,
                        action=action,
                        category=cat,
                        rule_ids=rule_ids,
                        reason_code=reason_code,
                        manual=is_manual,
                    )
                )

    # Sort issues deterministically so permutation invariance holds for issues too!
    issues.sort(
        key=lambda i: (
            i.source or 0,
            i.record or 0,
            i.span.start if i.span else -1,
            i.span.end if i.span else -1,
            i.code,
            i.rule_id or "",
        )
    )
    status = SectionStatus.REVIEW if issues else SectionStatus.PASS
    reason_codes = _dedupe_codes(issues) if issues else ("policy_resolved",)

    return PolicyPlan(
        status=status,
        decisions=tuple(decisions),
        issues=tuple(issues),
        reason_codes=reason_codes,
    )
