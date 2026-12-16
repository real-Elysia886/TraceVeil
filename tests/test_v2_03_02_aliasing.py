"""One-shot alias session tests assert relationships, not random spellings."""

from collections import deque
import unittest

from traceveil.v2.contracts import ContractError, FindingCategory
from traceveil.v2.aliasing import AliasSession, ALIASABLE_CATEGORIES


class DeterministicRng:
    def __init__(self, *values):
        self.values = deque(values)
        self.calls = []

    def __call__(self, size):
        self.calls.append(size)
        if not self.values:
            raise AssertionError("unexpected extra random request")
        value = self.values.popleft()
        return value


class AliasSessionTests(unittest.TestCase):
    def test_same_entity_cross_roles_reuses_one_alias(self):
        session = AliasSession()
        gateway = session.alias(FindingCategory.REQUEST_ID, "service-a", "request-17")
        app = session.alias("request_id", "service-a", "request-17")
        self.assertEqual(gateway, app)
        self.assertNotEqual(gateway, "request-17")
        self.assertEqual(session.public_view()["alias_count"], 1)

    def test_scope_and_strict_original_types_are_separate(self):
        session = AliasSession()
        values = [
            session.alias("request_id", "tenant-a", 17),
            session.alias("request_id", "tenant-a", "17"),
            session.alias("request_id", "tenant-b", 17),
        ]
        self.assertEqual(len(set(values)), 3)
        self.assertNotEqual(session.alias("request_id", "tenant-a", 17),
                            session.alias("request_id", "tenant-a", "17"))
        self.assertEqual(session.public_view()["alias_count"], 3)

    def test_generated_alias_collision_is_retried(self):
        rng = DeterministicRng(b"N" * 16, b"T" * 16, b"T" * 16, b"U" * 16)
        session = AliasSession(rng=rng)
        first = session.alias("request_id", "scope", "first-original")
        second = session.alias("request_id", "scope", "second-original")
        self.assertNotEqual(first, second)
        self.assertEqual(len(rng.calls), 4)
        self.assertEqual(session.public_view()["alias_count"], 2)

    def test_alias_matching_any_registered_original_text_is_retried(self):
        nonce, token1, token2 = b"N" * 16, b"T" * 16, b"U" * 16
        colliding_alias = f"tv_request_id_{nonce.hex()}_{token1.hex()}"
        rng = DeterministicRng(nonce, token1, token2)
        session = AliasSession(rng=rng)
        assigned = session.alias("request_id", "scope", colliding_alias)
        self.assertNotEqual(assigned, colliding_alias)
        self.assertEqual(len(rng.calls), 3)

    def test_high_risk_categories_are_rejected_before_randomness_or_storage(self):
        rng = DeterministicRng(b"N" * 16)
        session = AliasSession(rng=rng)
        categories = (
            "credential", "secret", "auth_header", "private_key",
            "connection_string", "unclosed_block",
        )
        for category in categories:
            with self.subTest(category=category):
                with self.assertRaises(ContractError) as raised:
                    session.alias(category, "scope", "ALIAS_SYNTHETIC_SECRET")
                self.assertEqual(raised.exception.code, "credential_aliasing_forbidden")
                self.assertIsNone(raised.exception.__cause__)
        self.assertEqual(session.public_view()["alias_count"], 0)
        self.assertEqual(rng.calls, [16])

    def test_only_explicitly_aliasable_categories_are_accepted(self):
        self.assertEqual(ALIASABLE_CATEGORIES, frozenset({
            FindingCategory.PATH_PREFIX, FindingCategory.FILENAME, FindingCategory.REQUEST_ID,
            FindingCategory.HOST, FindingCategory.EMAIL, FindingCategory.IP_ADDRESS,
            FindingCategory.USER_IDENTITY,
        }))
        for rejected in ("unknown", "uncovered_text", "credential", "not-a-category"):
            with self.subTest(category=rejected):
                session = AliasSession()
                with self.assertRaises(ContractError) as raised:
                    session.alias(rejected, "scope", "synthetic")
                expected = "credential_aliasing_forbidden" if rejected == "credential" else "alias_category_not_allowed"
                self.assertEqual(raised.exception.code, expected)

    def test_session_repr_and_public_view_do_not_disclose_aliases_or_originals(self):
        session = AliasSession()
        original = "ORIGINAL_SYNTHETIC_VALUE_91f0"
        alias = session.alias("host", "private-scope", original)
        rendered = repr(session) + repr(session.public_view())
        for private in (original, alias, "private-scope"):
            self.assertNotIn(private, rendered)
        self.assertEqual(set(session.public_view()), {"active", "alias_count", "categories"})

    def test_distinct_sessions_do_not_reuse_mappings(self):
        first = AliasSession()
        second = AliasSession()
        original = "same-source-value"
        first_alias = first.alias("host", "scope", original)
        second_alias = second.alias("host", "scope", original)
        self.assertNotEqual(first_alias, second_alias)
        self.assertEqual(first.public_view()["alias_count"], 1)
        self.assertEqual(second.public_view()["alias_count"], 1)

    def test_clear_erases_both_directions_and_rotates_session_identity(self):
        rng = DeterministicRng(b"A" * 16, b"T" * 16, b"B" * 16, b"T" * 16, b"T" * 16)
        session = AliasSession(rng=rng)
        before = session.alias("host", "scope", "clear-original")
        self.assertEqual(session.public_view()["alias_count"], 1)
        session.clear()
        self.assertEqual(session.public_view(), {"active": True, "alias_count": 0, "categories": []})
        after = session.alias("host", "scope", "clear-original")
        self.assertNotEqual(before, after)
        self.assertEqual(len(rng.calls), 4)

    def test_bad_types_and_empty_scope_are_fixed_errors(self):
        session = AliasSession()
        cases = [
            ("host", "", "x", "invalid_alias_scope"),
            ("host", "scope", True, "invalid_alias_original"),
            ("host", "scope", "", "invalid_alias_original"),
            (True, "scope", "x", "invalid_alias_category"),
            ("host", 3, "x", "invalid_alias_scope"),
        ]
        for category, scope, original, code in cases:
            with self.subTest(code=code, scope=scope):
                with self.assertRaises(ContractError) as raised:
                    session.alias(category, scope, original)
                self.assertEqual(raised.exception.code, code)

    def test_rng_must_return_exact_entropy_bytes_and_retries_are_bounded(self):
        for bad in (b"", "not bytes", b"x"):
            with self.subTest(bad=bad):
                values = [b"N" * 16, bad]
                rng = DeterministicRng(*values)
                session = AliasSession(rng=rng)
                with self.assertRaises(ContractError) as raised:
                    session.alias("host", "scope", "value")
                self.assertEqual(raised.exception.code, "alias_random_source_error")
        rng = DeterministicRng(*([b"N" * 16] + [b"T" * 16] * 129))
        session = AliasSession(rng=rng)
        session.alias("host", "scope", "one")
        with self.assertRaises(ContractError) as raised:
            session.alias("host", "scope", "two")
        self.assertEqual(raised.exception.code, "alias_generation_failed")
        self.assertEqual(session.public_view()["alias_count"], 1)


if __name__ == "__main__":
    unittest.main()
