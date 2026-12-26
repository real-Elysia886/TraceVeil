"""Tests for V2-02-06: path prefix/filename separation, hosts, emails, IPs, and request fields."""

from __future__ import annotations

import json
import unittest

from traceveil.v2.contracts import FindingCategory, PolicyAction
from traceveil.v2.detect_entities import (
    _FileIdentityRegistry,
    detect_entities_in_record,
    detect_entities_in_text,
)


class V20206DetectEntitiesTests(unittest.TestCase):
    def test_v2_02_06_paths_both_os_chinese_username_and_same_basename_disambiguation(self):
        text = (
            'File "/home/demo_user/shop_a/client.py", line 42\n'
            'File "/home/demo_user/shop_b/client.py", line 88\n'
            'File "C:\\Users\\张伟\\my repo\\service\\secret_helper.py", line 12\n'
        )
        findings = detect_entities_in_text(text, allowed_basenames={"client.py"})

        prefixes = [f for f in findings if f.category is FindingCategory.PATH_PREFIX]
        filenames = [f for f in findings if f.category is FindingCategory.FILENAME]
        self.assertEqual(len(prefixes), 3)
        self.assertEqual(len(filenames), 3)

        prefix_slices = [text[f.location.span.start : f.location.span.end] for f in prefixes]  # type: ignore[union-attr]
        file_slices = [text[f.location.span.start : f.location.span.end] for f in filenames]  # type: ignore[union-attr]
        self.assertEqual(
            prefix_slices,
            [
                "/home/demo_user/shop_a/",
                "/home/demo_user/shop_b/",
                "C:\\Users\\张伟\\my repo\\service\\",
            ],
        )
        self.assertEqual(file_slices, ["client.py", "client.py", "secret_helper.py"])

        # Prefix always removed; allowlisted client.py kept; unknown secret_helper.py aliased/hidden.
        self.assertTrue(all(f.suggested_action is PolicyAction.REMOVE for f in prefixes))
        self.assertEqual(
            [f.suggested_action for f in filenames],
            [PolicyAction.KEEP, PolicyAction.KEEP, PolicyAction.ALIAS],
        )

        # Two same-named client.py from different directories get distinct opaque file scopes!
        self.assertNotEqual(filenames[0].scope, filenames[1].scope)
        self.assertEqual(prefixes[0].scope, filenames[0].scope)
        self.assertEqual(prefixes[1].scope, filenames[1].scope)

        # Neither Chinese username nor paths appear in public dicts or repr.
        public_blob = json.dumps([f.to_public_dict() for f in findings], ensure_ascii=False)
        for forbidden in ("demo_user", "张伟", "shop_a", "shop_b", "secret_helper.py"):
            self.assertNotIn(forbidden, public_blob)
            self.assertNotIn(forbidden, repr(findings))

    def test_unc_paths_remove_server_and_share_prefix(self):
        text = (
            r'unc="\\fileserver\engineering\Users\alice\service\worker.py" '
            r'bare=\\backup\share\build\worker.py'
        )
        findings = detect_entities_in_text(text, allowed_basenames={"worker.py"})
        prefixes = [f for f in findings if f.category is FindingCategory.PATH_PREFIX]
        filenames = [f for f in findings if f.category is FindingCategory.FILENAME]

        self.assertEqual(
            [text[f.location.span.start : f.location.span.end] for f in prefixes],  # type: ignore[union-attr]
            [r"\\fileserver\engineering\Users\alice\service" + "\\", r"\\backup\share\build" + "\\"],
        )
        self.assertEqual(
            [text[f.location.span.start : f.location.span.end] for f in filenames],  # type: ignore[union-attr]
            ["worker.py", "worker.py"],
        )
        self.assertTrue(all(f.suggested_action is PolicyAction.REMOVE for f in prefixes))
        self.assertTrue(all(f.suggested_action is PolicyAction.KEEP for f in filenames))
        public_blob = json.dumps([f.to_public_dict() for f in findings], ensure_ascii=False)
        for forbidden in ("fileserver", "engineering", "alice", "backup", "share", "build"):
            self.assertNotIn(forbidden, public_blob)
            self.assertNotIn(forbidden, repr(findings))

    def test_json_escaped_unc_path_is_detected_inside_record(self):
        for key in ("file", "message"):
            for path in (r"\\fileserver\team share\Users\张伟\worker.py", r"\\?\UNC\fileserver\team\worker.py"):
                with self.subTest(key=key, path=path):
                    raw = json.dumps({key: path}, ensure_ascii=False)
                    findings = detect_entities_in_record(json.loads(raw), raw)
                    self.assertEqual(
                        [(f.category, raw[f.location.span.start:f.location.span.end]) for f in findings],
                        [
                            (FindingCategory.PATH_PREFIX, json.dumps(path.removesuffix("worker.py"), ensure_ascii=False)[1:-1]),
                            (FindingCategory.FILENAME, "worker.py"),
                        ],
                    )

    def test_unc_root_is_private_even_if_share_name_is_an_allowed_basename(self):
        text = r"\\fileserver\team"
        hits = detect_entities_in_text(text, allowed_basenames={"team"})
        self.assertEqual([hit.category for hit in hits], [FindingCategory.PATH_PREFIX])
        self.assertEqual(hits[0].location.span.end, len(text))
        self.assertIs(hits[0].suggested_action, PolicyAction.REMOVE)
        for ordinary in (r"\\n\\t", r"\\word", r"\\", r"regex=\\d+", r"relative\\folder\\run"):
            with self.subTest(ordinary=ordinary):
                self.assertEqual(detect_entities_in_text(ordinary), ())

    def test_unc_path_scope_is_stable_across_escapes_and_distinct_from_posix(self):
        registry = _FileIdentityRegistry()
        path = r"\\srv\projects\client.py"

        def scope(text):
            hits = detect_entities_in_text(text, file_registry=registry)
            return next(hit.scope for hit in hits if hit.category is FindingCategory.FILENAME)

        self.assertEqual(scope(path), scope(json.dumps(path)))
        self.assertEqual(scope(path), scope(r"\\?\UNC\srv\projects\client.py"))
        self.assertNotEqual(scope(path), scope("/srv/projects/client.py"))

    def test_v2_02_06_email_and_host_overlap_detected_cleanly(self):
        text = "notify alice@mail.internal.example via api.shop.internal"
        findings = detect_entities_in_text(text)

        extracted = [
            (f.category, text[f.location.span.start : f.location.span.end])  # type: ignore[union-attr]
            for f in findings
        ]
        self.assertIn((FindingCategory.EMAIL, "alice@mail.internal.example"), extracted)
        self.assertIn((FindingCategory.HOST, "mail.internal.example"), extracted)
        self.assertIn((FindingCategory.HOST, "api.shop.internal"), extracted)

        # Verify email span strictly contains overlapping host span.
        email_span = next(f.location.span for f in findings if f.category is FindingCategory.EMAIL)
        mail_host_span = next(
            f.location.span
            for f in findings
            if f.category is FindingCategory.HOST
            and text[f.location.span.start : f.location.span.end] == "mail.internal.example"  # type: ignore[union-attr]
        )
        assert email_span is not None and mail_host_span is not None
        self.assertLess(email_span.start, mail_host_span.start)
        self.assertEqual(email_span.end, mail_host_span.end)

    def test_v2_02_06_ipv4_ipv6_strict_boundaries_no_12_vs_123_confusion(self):
        text = "src=10.88.0.12 dst=10.88.0.123:8080 v6=[2001:db8::1]:443 bad=999.1.2.3 time=12:34:56"
        findings = detect_entities_in_text(text)
        ips = [
            (f.rule_id, text[f.location.span.start : f.location.span.end])  # type: ignore[union-attr]
            for f in findings
            if f.category is FindingCategory.IP_ADDRESS
        ]
        self.assertEqual(
            ips,
            [
                ("entity.ipv4", "10.88.0.12"),
                ("entity.ipv4", "10.88.0.123"),
                ("entity.ipv6", "2001:db8::1"),
            ],
        )

    def test_v2_02_06_short_numbers_placeholders_and_explicit_request_fields(self):
        # Free text short numbers (status=504, line=42) must NOT produce request_id hits.
        free_findings = detect_entities_in_text("status=504 error=TimeoutError line=42 retries=3")
        self.assertEqual(free_findings, ())

        # Structured record with explicit request field vs diagnostic numbers.
        raw = '{"request_id":"r-17","status":504,"line":42,"event":"TimeoutError"}'
        findings = detect_entities_in_record(json.loads(raw), raw, source=1, record=1, line=1)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].category, FindingCategory.REQUEST_ID)
        assert findings[0].location.span is not None
        self.assertEqual(raw[findings[0].location.span.start : findings[0].location.span.end], "r-17")

        # Short integer request_id IS detected ONLY because key is explicitly configured.
        raw_int = '{"req":17,"status":504,"line":42}'
        int_findings = detect_entities_in_record(json.loads(raw_int), raw_int, source=2, record=1, line=1)
        self.assertEqual(len(int_findings), 1)
        self.assertEqual(int_findings[0].category, FindingCategory.REQUEST_ID)
        assert int_findings[0].location.span is not None
        self.assertEqual(raw_int[int_findings[0].location.span.start : int_findings[0].location.span.end], "17")

        # Empty / null / nil-UUID / ignored placeholders produce ZERO request_id hits.
        for placeholder in (None, "", "   ", "00000000-0000-0000-0000-000000000000", "UNASSIGNED"):
            with self.subTest(placeholder=placeholder):
                raw_ph = json.dumps({"request_id": placeholder, "status": 504, "line": 42})
                ph_findings = detect_entities_in_record(
                    json.loads(raw_ph),
                    raw_ph,
                    ignore_values=("UNASSIGNED",),
                )
                self.assertEqual(ph_findings, ())

    def test_v2_02_06_shared_file_registry_keeps_identical_paths_same_scope_across_records(self):
        reg = _FileIdentityRegistry()
        r1 = '{"req":"r-17","file":"/home/demo_user/shop/client.py","line":42}'
        r2 = '{"req":"r-28","file":"/home/demo_user/shop/client.py","line":88}'
        r3 = '{"req":"r-29","file":"/home/demo_user/other/client.py","line":99}'
        f1 = detect_entities_in_record(json.loads(r1), r1, allowed_basenames={"client.py"}, file_registry=reg)
        f2 = detect_entities_in_record(json.loads(r2), r2, allowed_basenames={"client.py"}, file_registry=reg)
        f3 = detect_entities_in_record(json.loads(r3), r3, allowed_basenames={"client.py"}, file_registry=reg)
        s1 = next(f.scope for f in f1 if f.category is FindingCategory.FILENAME)
        s2 = next(f.scope for f in f2 if f.category is FindingCategory.FILENAME)
        s3 = next(f.scope for f in f3 if f.category is FindingCategory.FILENAME)
        self.assertEqual(s1, s2)
        self.assertNotEqual(s1, s3)

    def test_url_email_and_host_inside_known_field_are_not_skipped(self):
        raw = '{"authorization":"https://alice@example.test/path"}'
        findings = detect_entities_in_record(json.loads(raw), raw)
        categories = {finding.category for finding in findings}
        self.assertIn(FindingCategory.EMAIL, categories)
        self.assertIn(FindingCategory.HOST, categories)


if __name__ == "__main__":
    unittest.main()
