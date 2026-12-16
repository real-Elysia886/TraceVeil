"""Tests for V2-03-01: order-invariant overlap resolution and monotonic manual annotations."""

from __future__ import annotations

from itertools import permutations
import unittest

from traceveil.v2.contracts import (
    ConfidenceStatus,
    Finding,
    FindingCategory,
    Location,
    PolicyAction,
    SectionStatus,
    TextSpan,
)
from traceveil.v2.detect_entities import detect_entities_in_text
from traceveil.v2.detect_secrets import detect_high_risk_in_text
from traceveil.v2.policy import ManualAnnotation, resolve_policy


def _mk_finding(
    fid: str,
    start: int,
    end: int,
    cat: FindingCategory,
    action: PolicyAction,
    *,
    source: int = 1,
    record: int = 1,
    rule_id: str = "rule.test",
) -> Finding:
    return Finding(
        finding_id=fid,
        location=Location(source=source, record=record, line=1, span=TextSpan(start=start, end=end)),
        category=cat,
        rule_id=rule_id,
        confidence=ConfidenceStatus.CONFIRMED,
        suggested_action=action,
    )


class V20301PolicyTests(unittest.TestCase):
    def _assert_non_overlapping(self, plan):
        by_pos = {}
        for d in plan.decisions:
            assert d.location.span is not None
            by_pos.setdefault(d.location.position_key, []).append(d.location.span)
        for spans in by_pos.values():
            for left, right in zip(spans, spans[1:]):
                self.assertLessEqual(left.end, right.start, "cross-write overlap detected")

    def test_v2_03_01_exhaustive_three_finding_permutations_across_all_overlap_geometries(self):
        scenarios = {
            "adjacent_non_overlapping": (
                (
                    _mk_finding("F1", 0, 5, FindingCategory.PATH_PREFIX, PolicyAction.REMOVE, rule_id="r.prefix"),
                    _mk_finding("F2", 5, 14, FindingCategory.FILENAME, PolicyAction.KEEP, rule_id="r.file"),
                    _mk_finding("F3", 14, 20, FindingCategory.REQUEST_ID, PolicyAction.ALIAS, rule_id="r.req"),
                ),
                SectionStatus.PASS,
                [(0, 5, PolicyAction.REMOVE), (5, 14, PolicyAction.KEEP), (14, 20, PolicyAction.ALIAS)],
                (),
            ),
            "containment_connection_string_removes_email_and_host": (
                (
                    _mk_finding("F1", 0, 45, FindingCategory.CONNECTION_STRING, PolicyAction.REMOVE, rule_id="r.conn"),
                    _mk_finding("F2", 13, 30, FindingCategory.EMAIL, PolicyAction.ALIAS, rule_id="r.email"),
                    _mk_finding("F3", 19, 30, FindingCategory.HOST, PolicyAction.ALIAS, rule_id="r.host"),
                ),
                SectionStatus.PASS,
                [(0, 45, PolicyAction.REMOVE)],
                ("remove_dominates_contained",),
            ),
            "containment_email_dominates_inner_host_plus_separate_ip": (
                (
                    _mk_finding("F1", 0, 25, FindingCategory.EMAIL, PolicyAction.ALIAS, rule_id="r.email"),
                    _mk_finding("F2", 6, 25, FindingCategory.HOST, PolicyAction.ALIAS, rule_id="r.host"),
                    _mk_finding("F3", 30, 40, FindingCategory.IP_ADDRESS, PolicyAction.ALIAS, rule_id="r.ip"),
                ),
                SectionStatus.PASS,
                [(0, 25, PolicyAction.ALIAS), (30, 40, PolicyAction.ALIAS)],
                ("containment_outer_alias",),
            ),
            "partial_overlap_remove_vs_alias_forces_review": (
                (
                    _mk_finding("F1", 0, 8, FindingCategory.SECRET, PolicyAction.REMOVE, rule_id="r.sec"),
                    _mk_finding("F2", 5, 14, FindingCategory.HOST, PolicyAction.ALIAS, rule_id="r.host"),
                    _mk_finding("F3", 20, 25, FindingCategory.REQUEST_ID, PolicyAction.ALIAS, rule_id="r.req"),
                ),
                SectionStatus.REVIEW,
                [(0, 14, PolicyAction.REVIEW), (20, 25, PolicyAction.ALIAS)],
                ("non_containment_conflict",),
            ),
            "partial_overlap_two_aliases_forces_review": (
                (
                    _mk_finding("F1", 2, 10, FindingCategory.HOST, PolicyAction.ALIAS, rule_id="r.host1"),
                    _mk_finding("F2", 6, 15, FindingCategory.EMAIL, PolicyAction.ALIAS, rule_id="r.email"),
                    _mk_finding("F3", 20, 24, FindingCategory.IP_ADDRESS, PolicyAction.ALIAS, rule_id="r.ip"),
                ),
                SectionStatus.REVIEW,
                [(2, 15, PolicyAction.REVIEW), (20, 24, PolicyAction.ALIAS)],
                ("partial_alias_conflict",),
            ),
            "cross_source_same_offsets_do_not_collide": (
                (
                    _mk_finding("F1", 0, 10, FindingCategory.CREDENTIAL, PolicyAction.REMOVE, source=1, record=1, rule_id="r.s1"),
                    _mk_finding("F2", 0, 10, FindingCategory.REQUEST_ID, PolicyAction.ALIAS, source=2, record=1, rule_id="r.s2"),
                    _mk_finding("F3", 0, 10, FindingCategory.HOST, PolicyAction.ALIAS, source=1, record=2, rule_id="r.s1r2"),
                ),
                SectionStatus.PASS,
                [(0, 10, PolicyAction.REMOVE), (0, 10, PolicyAction.ALIAS), (0, 10, PolicyAction.ALIAS)],
                (),
            ),
        }

        for name, (triple, expected_status, expected_shape, expected_reasons) in scenarios.items():
            with self.subTest(scenario=name):
                baseline_public = None
                for perm in permutations(triple):
                    plan = resolve_policy(perm)
                    self._assert_non_overlapping(plan)
                    self.assertEqual(plan.status, expected_status)
                    actual_shape = [
                        (d.location.span.start, d.location.span.end, d.action)  # type: ignore[union-attr]
                        for d in plan.decisions
                    ]
                    self.assertEqual(actual_shape, expected_shape)
                    for reason in expected_reasons:
                        self.assertIn(reason, [d.reason_code for d in plan.decisions])
                    pub = plan.to_public_dict()
                    if baseline_public is None:
                        baseline_public = pub
                    else:
                        self.assertEqual(pub, baseline_public, "permutation produced different plan")

    def test_v2_03_01_connection_string_with_email_and_password_end_to_end_single_remove(self):
        text = "dsn=postgresql://alice@corp.example:SYNTH_PASS@db.corp.example:5432/shop status=504"
        secret_hits = detect_high_risk_in_text(text)
        entity_hits = detect_entities_in_text(text)
        combined = secret_hits + entity_hits
        self.assertGreaterEqual(len(combined), 2)

        plan_fwd = resolve_policy(combined, source_lengths={1: len(text)})
        plan_rev = resolve_policy(tuple(reversed(combined)), source_lengths={1: len(text)})
        self.assertEqual(plan_fwd.to_public_dict(), plan_rev.to_public_dict())
        self.assertEqual(plan_fwd.status, SectionStatus.PASS)
        self.assertEqual(len(plan_fwd.decisions), 1)
        dec = plan_fwd.decisions[0]
        self.assertEqual(dec.action, PolicyAction.REMOVE)
        self.assertEqual(dec.category, FindingCategory.CONNECTION_STRING)
        assert dec.location.span is not None
        self.assertEqual(
            text[dec.location.span.start : dec.location.span.end],
            "postgresql://alice@corp.example:SYNTH_PASS@db.corp.example:5432/shop",
        )

    def test_v2_03_01_out_of_bounds_spans_are_rejected_to_review(self):
        f_ok = _mk_finding("F1", 0, 5, FindingCategory.REQUEST_ID, PolicyAction.ALIAS)
        f_oob = _mk_finding("F2", 8, 25, FindingCategory.HOST, PolicyAction.ALIAS)
        plan = resolve_policy((f_oob, f_ok), source_lengths={1: 12})
        self.assertEqual(plan.status, SectionStatus.REVIEW)
        self.assertIn("span_out_of_bounds", plan.reason_codes)
        self.assertEqual(len(plan.decisions), 1)
        self.assertEqual(plan.decisions[0].location.span, TextSpan(start=0, end=5))

    def test_v2_03_01_manual_annotations_cannot_keep_credentials_but_can_upgrade_or_remove_uncovered(self):
        cred = _mk_finding("F1", 0, 20, FindingCategory.CREDENTIAL, PolicyAction.REMOVE, rule_id="secret.key_value")
        keep_cred = ManualAnnotation(
            location=Location(source=1, record=1, line=1, span=TextSpan(start=0, end=20)),
            action=PolicyAction.KEEP,
            category=FindingCategory.CREDENTIAL,
        )
        plan_forbidden = resolve_policy((cred,), manual_annotations=(keep_cred,))
        self.assertEqual(plan_forbidden.status, SectionStatus.REVIEW)
        self.assertIn("manual_credential_keep_forbidden", plan_forbidden.reason_codes)
        # Credential MUST remain REMOVE even when user requested KEEP!
        self.assertEqual(len(plan_forbidden.decisions), 1)
        self.assertEqual(plan_forbidden.decisions[0].action, PolicyAction.REMOVE)

        # Upgrading an allowlisted filename KEEP -> REMOVE and removing an uncovered segment succeeds cleanly.
        fn = _mk_finding("F2", 0, 9, FindingCategory.FILENAME, PolicyAction.KEEP, rule_id="entity.filename")
        upgrade = ManualAnnotation(
            location=Location(source=1, record=1, line=1, span=TextSpan(start=0, end=9)),
            action=PolicyAction.REMOVE,
            category=FindingCategory.FILENAME,
        )
        rm_uncovered = ManualAnnotation(
            location=Location(source=1, record=1, line=1, span=TextSpan(start=15, end=30)),
            action=PolicyAction.REMOVE,
            category=FindingCategory.UNCOVERED_TEXT,
        )
        plan_ok = resolve_policy((fn,), manual_annotations=(upgrade, rm_uncovered))
        self.assertEqual(plan_ok.status, SectionStatus.PASS)
        self.assertEqual([d.action for d in plan_ok.decisions], [PolicyAction.REMOVE, PolicyAction.REMOVE])
        self.assertTrue(all(d.manual for d in plan_ok.decisions))


if __name__ == "__main__":
    unittest.main()
