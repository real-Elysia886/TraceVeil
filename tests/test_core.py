"""Self-contained checks for the declared correlation contract."""

from copy import deepcopy
import json
import unittest

from traceveil import TraceVeilError, load_schema, transform, verify


NIL_GUID = "00000000-0000-0000-0000-000000000000"


def schema_document():
    return {
        "version": 1,
        "namespaces": {
            "host": {"fields": ["Hostname"]},
            "process": {"fields": ["ProcessGuid", "ParentProcessGuid"]},
            "session": {"fields": ["LogonId"]},
            "ip": {"fields": ["SourceIp", "DestinationIp"]},
        },
        "preserve_fields": [
            "EventRecordID", "EventID", "Protocol", "SourcePort", "DestinationPort"
        ],
        "scan_text_fields": ["CommandLine"],
        "links": [
            {"name": "process_parent", "fields": ["ProcessGuid", "ParentProcessGuid"]},
            {"name": "host_session", "fields": ["Hostname", "LogonId"]},
            {
                "name": "network_tuple",
                "fields": [
                    "SourceIp", "SourcePort", "DestinationIp", "DestinationPort", "Protocol"
                ],
            },
        ],
    }


def original_records():
    return [
        {
            "EventRecordID": 101, "EventID": 1, "Hostname": "internal-soc-host.example",
            "ProcessGuid": "real-parent-guid-sensitive", "ParentProcessGuid": NIL_GUID,
            "LogonId": "real-sensitive-logon", "SourceIp": "10.88.0.11",
            "DestinationIp": "10.88.0.12", "SourcePort": 52123,
            "DestinationPort": 443, "Protocol": "tcp", "CommandLine": "cmd /c whoami",
        },
        {
            "EventRecordID": 102, "EventID": 3, "Hostname": "internal-soc-host.example",
            "ProcessGuid": "real-child-guid-sensitive",
            "ParentProcessGuid": "real-parent-guid-sensitive",
            "LogonId": "real-sensitive-logon", "SourceIp": "10.88.0.12",
            "DestinationIp": "10.88.0.11", "SourcePort": 443,
            "DestinationPort": 52123, "Protocol": "tcp", "CommandLine": "cmd /c dir",
        },
    ]


def independently_renamed_records():
    values = {
        "internal-soc-host.example": "host-token-a",
        "real-parent-guid-sensitive": "process-token-a",
        "real-child-guid-sensitive": "process-token-b",
        "real-sensitive-logon": "session-token-a",
        "10.88.0.11": "ip-token-a",
        "10.88.0.12": "ip-token-b",
    }
    records = original_records()
    for record in records:
        for field in ("Hostname", "ProcessGuid", "ParentProcessGuid", "LogonId", "SourceIp", "DestinationIp"):
            record[field] = values.get(record[field], record[field])
    return records


class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.schema = load_schema(schema_document())
        self.before = original_records()
        self.after = independently_renamed_records()

    def assert_failure(self, report, code):
        self.assertEqual(report["status"], "FAIL")
        self.assertGreater(report["issue_count"], 0)
        self.assertIn(code, {issue["code"] for issue in report["issues"]})

    def test_independent_bijection_preserves_cross_role_links(self):
        report = verify(self.before, self.after, self.schema)
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["issue_count"], 0)
        self.assertEqual(report["before_records"], 2)
        self.assertEqual(report["after_records"], 2)
        self.assertEqual(report["issues"], [])

    def test_shared_parent_alias_split_is_detected(self):
        self.after[1]["ParentProcessGuid"] = "different-parent-token"
        self.assert_failure(verify(self.before, self.after, self.schema), "entity_split")

    def test_redacted_merge_is_detected_across_fields(self):
        for record in self.after:
            record["SourceIp"] = "[REDACTED]"
            record["DestinationIp"] = "[REDACTED]"
        self.assert_failure(verify(self.before, self.after, self.schema), "entity_merge")

    def test_network_endpoint_split_is_detected_across_roles(self):
        self.after[1]["SourceIp"] = "different-source-token"
        self.assert_failure(verify(self.before, self.after, self.schema), "entity_split")

    def test_dropped_record_is_detected(self):
        self.assert_failure(verify(self.before, self.after[:1], self.schema), "record_count_changed")

    def test_extra_record_is_detected(self):
        self.assert_failure(verify(self.before, self.after + [self.after[0]], self.schema), "record_count_changed")

    def test_preserved_network_port_cannot_change(self):
        self.after[1]["DestinationPort"] = 80
        self.assert_failure(verify(self.before, self.after, self.schema), "preserved_field_changed")

    def test_stable_record_identity_detects_reordering(self):
        self.assert_failure(verify(self.before, list(reversed(self.after)), self.schema), "preserved_field_changed")

    def test_unchanged_entity_is_reported(self):
        for index in range(2):
            self.after[index]["Hostname"] = self.before[index]["Hostname"]
        self.assert_failure(verify(self.before, self.after, self.schema), "entity_unchanged")

    def test_original_entity_in_free_text_is_reported(self):
        self.after[0]["CommandLine"] = "connect to 10.88.0.12 using real-sensitive-logon"
        self.assert_failure(verify(self.before, self.after, self.schema), "text_residual")

    def test_entity_missing_field_is_detected(self):
        del self.after[0]["Hostname"]
        self.assert_failure(verify(self.before, self.after, self.schema), "field_presence_changed")

    def test_null_and_absent_are_not_equivalent(self):
        self.before[0]["ParentProcessGuid"] = None
        del self.after[0]["ParentProcessGuid"]
        self.assert_failure(verify(self.before, self.after, self.schema), "field_presence_changed")

    def test_adding_previously_absent_entity_is_detected(self):
        del self.before[0]["ParentProcessGuid"]
        self.after[0]["ParentProcessGuid"] = None
        self.assert_failure(verify(self.before, self.after, self.schema), "field_presence_changed")

    def test_same_missing_optional_fields_are_allowed(self):
        del self.before[0]["ParentProcessGuid"]
        del self.after[0]["ParentProcessGuid"]
        self.assertEqual(verify(self.before, self.after, self.schema)["status"], "PASS")

    def test_nil_placeholder_is_not_renamed(self):
        self.after[0]["ParentProcessGuid"] = "made-up-root-process"
        self.assert_failure(verify(self.before, self.after, self.schema), "placeholder_changed")

    def test_nonempty_entity_cannot_become_null(self):
        self.after[1]["ProcessGuid"] = None
        report = verify(self.before, self.after, self.schema)
        self.assertEqual(report["status"], "FAIL")
        self.assertTrue({"entity_missing", "placeholder_changed"} & {i["code"] for i in report["issues"]})

    def test_preserved_values_compare_json_types(self):
        for left, right in ((1, True), (1, 1.0), (False, 0)):
            with self.subTest(left=left, right=right):
                before, after = deepcopy(self.before), deepcopy(self.after)
                before[0]["EventID"] = left
                after[0]["EventID"] = right
                self.assert_failure(verify(before, after, self.schema), "preserved_field_changed")

    def test_entities_of_distinct_json_types_cannot_merge(self):
        schema = load_schema({"version": 1, "namespaces": {"identity": {"fields": ["value"]}}})
        report = verify([{"value": 1}, {"value": "1"}], [{"value": "one"}, {"value": "one"}], schema)
        self.assert_failure(report, "entity_merge")

    def test_permuting_original_values_is_not_privacy_success(self):
        schema = load_schema({"version": 1, "namespaces": {"identity": {"fields": ["value"]}}})
        report = verify(
            [{"value": "real-sensitive-a"}, {"value": "real-sensitive-b"}],
            [{"value": "real-sensitive-b"}, {"value": "real-sensitive-a"}], schema,
        )
        self.assert_failure(report, "entity_value_reused")

    def test_changing_json_type_cannot_reuse_original_identity_text(self):
        schema = load_schema({"version": 1, "namespaces": {"identity": {"fields": ["value"]}}})
        for original, output in ((12345, "12345"), ("12345", 12345)):
            with self.subTest(original=original, output=output):
                self.assert_failure(verify([{"value": original}], [{"value": output}], schema), "entity_value_reused")

    def test_entirely_unobserved_namespace_cannot_pass(self):
        schema = load_schema({"version": 1, "namespaces": {"identity": {"fields": ["value", "parent"]}}})
        report = verify([{"unrelated": "event"}], [{"unrelated": "event"}], schema)
        self.assert_failure(report, "namespace_unobserved")

    def test_present_empty_namespace_values_still_count_as_observed(self):
        schema = load_schema({"version": 1, "namespaces": {"identity": {"fields": ["value"]}}})
        for placeholder in (None, "", " \t ", NIL_GUID):
            with self.subTest(placeholder=placeholder):
                records = [{"value": placeholder}]
                self.assertEqual(verify(records, deepcopy(records), schema)["status"], "PASS")

    def test_zero_and_ordinary_words_are_entities_by_default(self):
        schema = load_schema({"version": 1, "namespaces": {"identity": {"fields": ["value"]}}})
        for original in (0, "0", "unknown", "none"):
            with self.subTest(original=original):
                before = [{"value": original}]
                self.assert_failure(verify(before, deepcopy(before), schema), "entity_unchanged")
                self.assertEqual(verify(before, [{"value": "new-alias"}], schema)["status"], "PASS")

    def test_explicit_integer_zero_placeholder_remains_type_strict(self):
        schema = load_schema({
            "version": 1,
            "namespaces": {"identity": {"fields": ["value"], "ignore_values": [0]}},
        })
        self.assertEqual(verify([{"value": 0}], [{"value": 0}], schema)["status"], "PASS")
        self.assert_failure(verify([{"value": "0"}], [{"value": "0"}], schema), "entity_unchanged")
        with self.assertRaises(TraceVeilError):
            verify([{"value": False}], [{"value": False}], schema)

    def test_issues_are_bounded_but_total_count_remains_truthful(self):
        report = verify(self.before, self.before, self.schema, max_issues=1)
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(len(report["issues"]), 1)
        self.assertGreater(report["issue_count"], 1)
        self.assertTrue(report["limited"])

    def test_custom_placeholder_is_kept_but_cannot_replace_real_entity(self):
        schema = load_schema({
            "version": 1,
            "namespaces": {"identity": {"fields": ["value"], "ignore_values": ["UNASSIGNED"]}},
        })
        self.assertEqual(verify([{"value": "UNASSIGNED"}], [{"value": "UNASSIGNED"}], schema)["status"], "PASS")
        self.assert_failure(verify([{"value": "real-sensitive"}], [{"value": "UNASSIGNED"}], schema), "entity_missing")

    def test_literal_residual_scan_covers_entities_from_other_records(self):
        self.after[0]["CommandLine"] = "inspect real-child-guid-sensitive"
        self.assert_failure(verify(self.before, self.after, self.schema), "text_residual")

    def test_multiple_literal_patterns_across_records_and_text_lines(self):
        schema = load_schema({
            "version": 1,
            "namespaces": {"identity": {"fields": ["value"]}},
            "scan_text_fields": ["message"],
        })
        before = [
            {"value": "source-sensitive-alpha", "message": "ordinary"},
            {"value": "source-sensitive-beta", "message": "ordinary"},
            {"value": "source-sensitive-gamma", "message": "ordinary"},
        ]
        clean = [
            {"value": "alias-a", "message": "line one\nline two"},
            {"value": "alias-b", "message": "source-sensitive-alph"},
            {"value": "alias-c", "message": "source-sensitive-bet"},
        ]
        self.assertEqual(verify(before, clean, schema)["status"], "PASS")
        leaked = deepcopy(clean)
        leaked[0]["message"] = "line one\nsource-sensitive-gamma\nsource-sensitive-beta"
        leaked[2]["message"] = "source-sensitive-alpha"
        report = verify(before, leaked, schema)
        self.assert_failure(report, "text_residual")
        residual_rows = {item["record_index"] for item in report["issues"] if item["code"] == "text_residual"}
        self.assertEqual(residual_rows, {1, 3})

    def test_broken_parent_is_reported_as_affected_relation(self):
        self.after[1]["ParentProcessGuid"] = "different-parent-token"
        report = verify(self.before, self.after, self.schema)
        self.assert_failure(report, "link_changed")
        affected = [issue for issue in report["issues"] if issue["code"] == "link_changed"]
        self.assertTrue(any(issue["relation"] == "process_parent" for issue in affected))

    def test_audit_never_contains_original_entity_values(self):
        self.after[0]["CommandLine"] = self.before[0]["Hostname"]
        self.after[1]["ParentProcessGuid"] = "broken-parent-alias"
        rendered = json.dumps(verify(self.before, self.after, self.schema), ensure_ascii=False)
        for record in self.before:
            for field in ("Hostname", "ProcessGuid", "LogonId", "SourceIp", "DestinationIp"):
                self.assertNotIn(record[field], rendered)
        self.assertNotIn("broken-parent-alias", rendered)

    def test_nested_suricata_style_fields(self):
        schema = load_schema({
            "version": 1, "namespaces": {"ip": {"fields": ["source.ip", "destination.ip"]}},
            "preserve_fields": ["event.id"],
            "links": [{"name": "flow", "fields": ["source.ip", "destination.ip"]}],
        })
        before = [{"source": {"ip": "10.90.1.1"}, "destination": {"ip": "10.90.1.2"}, "event": {"id": 3}}]
        after = [{"source": {"ip": "source-token"}, "destination": {"ip": "destination-token"}, "event": {"id": 3}}]
        self.assertEqual(verify(before, after, schema)["status"], "PASS")

    def test_literal_dotted_fields_are_supported(self):
        schema = load_schema({"version": 1, "namespaces": {"ip": {"fields": ["source.ip"]}}})
        self.assertEqual(verify([{"source.ip": "10.90.1.1"}], [{"source.ip": "ip-token"}], schema)["status"], "PASS")

    def test_ambiguous_literal_and_nested_path_is_rejected(self):
        schema = load_schema({"version": 1, "namespaces": {"ip": {"fields": ["source.ip"]}}})
        ambiguous = [{"source.ip": "10.90.1.1", "source": {"ip": "10.90.1.2"}}]
        with self.assertRaises(TraceVeilError):
            verify(ambiguous, [{"source.ip": "ip-token"}], schema)


class TransformationTests(unittest.TestCase):
    def test_reference_transform_is_deterministic_and_does_not_mutate_input(self):
        before = original_records()
        snapshot = deepcopy(before)
        schema = load_schema(schema_document())
        first = transform(before, schema, key=b"unit-test-key-32-bytes-long-value!")
        second = transform(before, schema, key=b"unit-test-key-32-bytes-long-value!")
        self.assertEqual(first, second)
        self.assertEqual(before, snapshot)
        self.assertIsNot(first, before)
        self.assertEqual(verify(before, first, schema)["status"], "PASS")
        self.assertEqual(first[0]["ProcessGuid"], first[1]["ParentProcessGuid"])
        self.assertEqual(first[0]["SourceIp"], first[1]["DestinationIp"])
        self.assertEqual(first[0]["ParentProcessGuid"], NIL_GUID)

    def test_different_keys_produce_different_aliases(self):
        schema = load_schema(schema_document())
        first = transform(original_records(), schema, key=b"first-unit-test-key-32-bytes-long!")
        second = transform(original_records(), schema, key=b"other-unit-test-key-32-bytes-long!")
        self.assertNotEqual(first[0]["Hostname"], second[0]["Hostname"])

    def test_transform_does_not_claim_to_clean_free_text(self):
        before = original_records()
        before[0]["CommandLine"] = "ping 10.88.0.12"
        schema = load_schema(schema_document())
        after = transform(before, schema, key=b"unit-test-key-32-bytes-long-value!")
        self.assertEqual(after[0]["CommandLine"], before[0]["CommandLine"])
        self.assertEqual(verify(before, after, schema)["status"], "FAIL")


class SchemaValidationTests(unittest.TestCase):
    def test_rejects_unknown_version(self):
        document = schema_document()
        document["version"] = 2
        with self.assertRaises(TraceVeilError):
            load_schema(document)

    def test_rejects_one_field_in_multiple_namespaces(self):
        document = schema_document()
        document["namespaces"]["second_host"] = {"fields": ["Hostname"]}
        with self.assertRaises(TraceVeilError):
            load_schema(document)

    def test_rejects_unclassified_link_endpoints(self):
        document = schema_document()
        document["links"].append({"name": "undeclared", "fields": ["Hostname", "UnlistedField"]})
        with self.assertRaises(TraceVeilError):
            load_schema(document)

    def test_rejects_entity_and_preserve_overlap(self):
        document = schema_document()
        document["preserve_fields"].append("Hostname")
        with self.assertRaises(TraceVeilError):
            load_schema(document)


if __name__ == "__main__":
    unittest.main()
