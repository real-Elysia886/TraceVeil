"""Tests for V2-01-01: immutable cross-module data contracts and public/internal separation."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import json
import unittest

from traceveil.v2 import (
    CONTRACT_SCHEMA_VERSION,
    MAX_CANDIDATE_BYTES,
    MAX_SOURCES,
    REPORT_FORMAT,
    SHARE_FORMAT,
    VERSION_TABLE,
    AuditReport,
    ConfidenceStatus,
    ContractError,
    CoverageMetrics,
    Decision,
    EnvelopeFormat,
    ExitCode,
    Finding,
    FindingCategory,
    InputKind,
    IssueRef,
    Location,
    PolicyAction,
    Record,
    RecordKind,
    SectionResult,
    SectionStatus,
    ShareHeader,
    ShareRecord,
    Source,
    SourceOrigin,
    TextSpan,
    compute_exit_code,
    parse_candidate_bytes,
    public_contract_examples,
    report_from_dict,
    serialize_candidate,
    validate_version,
)


class V20101ContractsTests(unittest.TestCase):
    def test_v2_01_01_public_examples_roundtrip_and_zero_leak_shape(self):
        examples = public_contract_examples()
        self.assertEqual(set(examples.keys()), {"single_request", "single_traceback"})

        forbidden_substrings = (
            "/home/",
            "C:\\",
            "DEMO_ONLY_NOT_A_CREDENTIAL",
            "r-17",
            "r-28",
            "sha256",
            "hmac",
            "raw_text",
            "raw_fields",
            "original_value",
            "replacement_value",
            "origin_hint",
        )

        for name, bundle in examples.items():
            with self.subTest(example=name):
                md_candidate = bundle["candidate_markdown"]
                jsonl_candidate = bundle["candidate_jsonl"]
                report = bundle["report"]

                parsed_md = parse_candidate_bytes(
                    md_candidate.payload_bytes,
                    expected_format=EnvelopeFormat.MARKDOWN,
                )
                parsed_auto_md = parse_candidate_bytes(md_candidate.payload_bytes)
                parsed_jsonl = parse_candidate_bytes(
                    jsonl_candidate.payload_bytes,
                    expected_format=EnvelopeFormat.JSONL,
                )
                parsed_auto_jsonl = parse_candidate_bytes(jsonl_candidate.payload_bytes)

                self.assertEqual(parsed_md.header, bundle["header"])
                self.assertEqual(parsed_md.records, bundle["records"])
                self.assertEqual(parsed_auto_md, parsed_md)
                self.assertEqual(parsed_jsonl.header, bundle["header"])
                self.assertEqual(parsed_jsonl.records, bundle["records"])
                self.assertEqual(parsed_auto_jsonl, parsed_jsonl)

                # Deterministic re-serialization produces identical bytes.
                re_md = serialize_candidate(
                    parsed_md.header,
                    parsed_md.records,
                    envelope_format=EnvelopeFormat.MARKDOWN,
                )
                re_jsonl = serialize_candidate(
                    parsed_jsonl.header,
                    parsed_jsonl.records,
                    envelope_format=EnvelopeFormat.JSONL,
                )
                self.assertEqual(re_md.payload_bytes, md_candidate.payload_bytes)
                self.assertEqual(re_jsonl.payload_bytes, jsonl_candidate.payload_bytes)

                # Public report round-trips cleanly.
                report_json = report.to_public_json()
                reconstructed = report_from_dict(json.loads(report_json))
                self.assertEqual(reconstructed, report)
                self.assertEqual(reconstructed.exit_code, ExitCode.PASS)

                # Public artifacts contain no raw snippets, paths, mappings, or digests.
                combined = (
                    md_candidate.payload_bytes.decode("utf-8")
                    + jsonl_candidate.payload_bytes.decode("utf-8")
                    + report_json
                )
                for forbidden in forbidden_substrings:
                    self.assertNotIn(forbidden, combined)

    def test_v2_01_01_objects_are_immutable(self):
        span = TextSpan(start=0, end=5)
        loc = Location(source=1, record=1, line=1, span=span)
        header = ShareHeader(profile="request", question="Check 504?")
        rec = ShareRecord(
            source=1,
            record=1,
            kind=RecordKind.REQUEST_RECORD,
            fields={"status": 504},
        )
        with self.assertRaises(FrozenInstanceError):
            span.start = 2  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            loc.record = 2  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            header.version = 2  # type: ignore[misc]
        with self.assertRaises(TypeError):
            rec.fields["status"] = 200  # type: ignore[index]

    def test_v2_01_01_version_table_and_unknown_version_rejection(self):
        self.assertEqual(VERSION_TABLE["share"]["format"], SHARE_FORMAT)
        self.assertEqual(VERSION_TABLE["share"]["schema_version"], CONTRACT_SCHEMA_VERSION)
        self.assertEqual(VERSION_TABLE["report"]["format"], REPORT_FORMAT)
        validate_version("share", SHARE_FORMAT, 1)
        validate_version("report", REPORT_FORMAT, 1)

        with self.assertRaises(ContractError) as ctx:
            validate_version("share", "traceveil-share-v99", 1)
        self.assertEqual(ctx.exception.code, "unsupported_format")

        with self.assertRaises(ContractError) as ctx:
            validate_version("share", SHARE_FORMAT, 2)
        self.assertEqual(ctx.exception.code, "unsupported_version")

        with self.assertRaises(ContractError) as ctx:
            validate_version("share", SHARE_FORMAT, True)  # type: ignore[arg-type]
        self.assertEqual(ctx.exception.code, "unsupported_version")

        # Unknown version inside serialized candidate bytes is rejected.
        bad_version_jsonl = (
            json.dumps(
                {
                    "format": SHARE_FORMAT,
                    "version": 99,
                    "profile": "request",
                    "question": "q",
                }
            )
            + "\n"
            + json.dumps(
                {
                    "source": 1,
                    "record": 1,
                    "kind": "request_record",
                    "fields": {"status": 504},
                }
            )
            + "\n"
        ).encode("utf-8")
        with self.assertRaises(ContractError) as ctx:
            parse_candidate_bytes(bad_version_jsonl, expected_format=EnvelopeFormat.JSONL)
        self.assertEqual(ctx.exception.code, "unsupported_version")

        # Unknown report version is rejected.
        report_dict = public_contract_examples()["single_request"]["report"].to_public_dict()
        report_dict["version"] = 2
        with self.assertRaises(ContractError) as ctx:
            report_from_dict(report_dict)
        self.assertEqual(ctx.exception.code, "unsupported_version")

    def test_v2_01_01_rejects_missing_keys_extra_keys_and_disallowed_fields(self):
        # Missing required key in header.
        missing_header_key = (
            json.dumps({"format": SHARE_FORMAT, "version": 1, "profile": "request"})
            + "\n"
            + json.dumps(
                {
                    "source": 1,
                    "record": 1,
                    "kind": "request_record",
                    "fields": {"status": 504},
                }
            )
            + "\n"
        ).encode("utf-8")
        with self.assertRaises(ContractError) as ctx:
            parse_candidate_bytes(missing_header_key, expected_format=EnvelopeFormat.JSONL)
        self.assertEqual(ctx.exception.code, "missing_required_field")

        # Missing required key in record.
        missing_record_key = (
            json.dumps(
                {
                    "format": SHARE_FORMAT,
                    "version": 1,
                    "profile": "request",
                    "question": "",
                }
            )
            + "\n"
            + json.dumps({"source": 1, "kind": "request_record", "fields": {"status": 504}})
            + "\n"
        ).encode("utf-8")
        with self.assertRaises(ContractError) as ctx:
            parse_candidate_bytes(missing_record_key, expected_format=EnvelopeFormat.JSONL)
        self.assertEqual(ctx.exception.code, "missing_required_field")

        # Unexpected metadata key in header or record is rejected.
        extra_meta_jsonl = (
            json.dumps(
                {
                    "format": SHARE_FORMAT,
                    "version": 1,
                    "profile": "request",
                    "question": "",
                    "source_path": "/home/secret/app.jsonl",
                }
            )
            + "\n"
            + json.dumps(
                {
                    "source": 1,
                    "record": 1,
                    "kind": "request_record",
                    "fields": {"status": 504},
                }
            )
            + "\n"
        ).encode("utf-8")
        with self.assertRaises(ContractError) as ctx:
            parse_candidate_bytes(extra_meta_jsonl, expected_format=EnvelopeFormat.JSONL)
        self.assertEqual(ctx.exception.code, "unexpected_field")

        # Disallowed raw field key or non-[REMOVED] authorization rejected.
        with self.assertRaises(ContractError) as ctx:
            ShareRecord(
                source=1,
                record=1,
                kind=RecordKind.REQUEST_GATEWAY,
                fields={"raw_secret_key": "value"},
            )
        self.assertEqual(ctx.exception.code, "disallowed_field")

        with self.assertRaises(ContractError) as ctx:
            ShareRecord(
                source=1,
                record=1,
                kind=RecordKind.REQUEST_GATEWAY,
                fields={"authorization": "Bearer SYNTHETIC_LEAK"},
            )
        self.assertEqual(ctx.exception.code, "unsafe_credential_field")

    def test_v2_01_01_rejects_duplicate_and_unsorted_positions(self):
        header = ShareHeader(profile="request", question="Check duplicate")
        rec1 = ShareRecord(
            source=1,
            record=1,
            kind=RecordKind.REQUEST_GATEWAY,
            fields={"request": "REQ_01", "status": 504},
        )
        rec1_dup = ShareRecord(
            source=1,
            record=1,
            kind=RecordKind.REQUEST_GATEWAY,
            fields={"request": "REQ_02", "status": 200},
        )
        rec2 = ShareRecord(
            source=1,
            record=2,
            kind=RecordKind.REQUEST_GATEWAY,
            fields={"request": "REQ_02", "status": 200},
        )

        with self.assertRaises(ContractError) as ctx:
            serialize_candidate(header, (rec1, rec1_dup))
        self.assertEqual(ctx.exception.code, "duplicate_position")

        with self.assertRaises(ContractError) as ctx:
            serialize_candidate(header, (rec2, rec1))
        self.assertEqual(ctx.exception.code, "unsorted_records")

        # Also rejected when parsed directly from raw bytes.
        dup_bytes = (
            json.dumps(header.to_dict())
            + "\n"
            + json.dumps(rec1.to_dict())
            + "\n"
            + json.dumps(rec1_dup.to_dict())
            + "\n"
        ).encode("utf-8")
        with self.assertRaises(ContractError) as ctx:
            parse_candidate_bytes(dup_bytes, expected_format=EnvelopeFormat.JSONL)
        self.assertEqual(ctx.exception.code, "duplicate_position")

        # Duplicate JSON keys rejected.
        dup_json_key = (
            '{"format":"traceveil-share-v1","version":1,"profile":"request","question":""}\n'
            '{"source":1,"record":1,"kind":"request_record","fields":{"status":504,"status":200}}\n'
        ).encode("utf-8")
        with self.assertRaises(ContractError) as ctx:
            parse_candidate_bytes(dup_json_key, expected_format=EnvelopeFormat.JSONL)
        self.assertEqual(ctx.exception.code, "duplicate_json_key")

    def test_v2_01_01_rejects_invalid_spans_and_positions(self):
        invalid_spans = [
            (-1, 5, None, None),
            (5, 5, None, None),
            (6, 5, None, None),
            (True, 5, None, None),
            (0, False, None, None),
            (0, 5, 1, None),
            (0, 5, None, 4),
            (0, 5, 4, 4),
            (0, 5, 5, 2),
        ]
        for start, end, raw_start, raw_end in invalid_spans:
            with self.subTest(span=(start, end, raw_start, raw_end)):
                with self.assertRaises(ContractError) as ctx:
                    TextSpan(start=start, end=end, raw_start=raw_start, raw_end=raw_end)  # type: ignore[arg-type]
                self.assertEqual(ctx.exception.code, "invalid_span")

        valid_span = TextSpan(start=10, end=18, raw_start=12, raw_end=22)
        self.assertEqual(
            TextSpan.from_dict(valid_span.to_public_dict()),
            valid_span,
        )

        for bad_source, bad_record in ((0, 1), (1, 0), (-1, 1), (True, 1), (1, False)):
            with self.subTest(pos=(bad_source, bad_record)):
                with self.assertRaises(ContractError) as ctx:
                    Location(source=bad_source, record=bad_record)  # type: ignore[arg-type]
                self.assertEqual(ctx.exception.code, "invalid_position")

        with self.assertRaises(ContractError) as ctx:
            ShareRecord(
                source=MAX_SOURCES + 1,
                record=1,
                kind=RecordKind.REQUEST_RECORD,
                fields={"status": 504},
            )
        self.assertEqual(ctx.exception.code, "source_limit_exceeded")

    def test_v2_01_01_markdown_fence_escaping_and_extra_prose_rejection(self):
        header = ShareHeader(
            profile="request",
            question="Why does ``` fence inside question fail to escape?",
            synthetic_demo=True,
        )
        rec = ShareRecord(
            source=1,
            record=1,
            kind=RecordKind.REQUEST_RECORD,
            fields={"status": 504, "message": "contains ```` ticks"},
        )
        candidate = serialize_candidate(header, (rec,), envelope_format=EnvelopeFormat.MARKDOWN)
        text = candidate.payload_bytes.decode("utf-8")
        self.assertIn("`````jsonl\n", text)
        parsed = parse_candidate_bytes(candidate.payload_bytes, expected_format=EnvelopeFormat.MARKDOWN)
        self.assertEqual(parsed.header, header)
        self.assertEqual(parsed.records, (rec,))

        # Trailing prose outside fence must be rejected by strict contract parser.
        tampered = candidate.payload_bytes + b"extra untrusted prose\n"
        with self.assertRaises(ContractError) as ctx:
            parse_candidate_bytes(tampered, expected_format=EnvelopeFormat.MARKDOWN)
        self.assertEqual(ctx.exception.code, "unexpected_envelope_prose")

        # Oversized candidate bytes rejected.
        with self.assertRaises(ContractError) as ctx:
            parse_candidate_bytes(b"a" * (MAX_CANDIDATE_BYTES + 1))
        self.assertEqual(ctx.exception.code, "candidate_too_large")

    def test_v2_01_01_internal_sensitive_sentinels_never_enter_public_views_or_repr(self):
        sentinels = {
            "raw_text": "SENTINEL_RAW_LINE_9911",
            "origin_hint": "C:\\Users\\SENTINEL_USER_PATH\\secret.jsonl",
            "raw_field_name": "SENTINEL_RAW_KEY_8822",
            "matched_text": "SENTINEL_CREDENTIAL_TOKEN_7733",
            "internal_note": "SENTINEL_INTERNAL_NOTE_6644",
            "original_value": "SENTINEL_ORIGINAL_REQ_5555",
            "replacement_value": "SENTINEL_ALIAS_MAP_4466",
        }

        source = Source(
            source_id=1,
            origin=SourceOrigin.FILE,
            declared_kind=InputKind.REQUEST_JSONL,
            label="gateway",
            raw_text=sentinels["raw_text"],
            raw_bytes=sentinels["raw_text"].encode("utf-8"),
            line_count=1,
            origin_hint=sentinels["origin_hint"],
        )
        loc = Location(source=1, record=1, line=1, span=TextSpan(start=0, end=10))
        record = Record(
            location=loc,
            kind=RecordKind.REQUEST_GATEWAY,
            raw_text=sentinels["raw_text"],
            raw_fields={sentinels["raw_field_name"]: sentinels["original_value"]},
            public_fields={"request": "REQ_01", "status": 504, "authorization": "[REMOVED]"},
        )
        finding = Finding(
            finding_id="F-0001",
            location=loc,
            category=FindingCategory.CREDENTIAL,
            rule_id="cred.auth_header",
            confidence=ConfidenceStatus.CONFIRMED,
            suggested_action=PolicyAction.REMOVE,
            scope="auth",
            matched_text=sentinels["matched_text"],
            raw_field_name=sentinels["raw_field_name"],
            internal_note=sentinels["internal_note"],
        )
        decision = Decision(
            decision_id="D-0001",
            location=loc,
            action=PolicyAction.ALIAS,
            category=FindingCategory.REQUEST_ID,
            rule_ids=("req.explicit",),
            reason_code="alias_consistent",
            manual=False,
            original_value=sentinels["original_value"],
            replacement_value=sentinels["replacement_value"],
        )
        report = AuditReport(
            mode="prepare",
            profile="request",
            privacy=SectionResult(
                name="privacy",
                status=SectionStatus.PASS,
                reason_codes=("zero_residuals",),
                checked_count=1,
                issue_count=0,
            ),
            utility=SectionResult(
                name="utility",
                status=SectionStatus.PASS,
                reason_codes=("query_preserved",),
                checked_count=1,
                issue_count=0,
            ),
            coverage=SectionResult(
                name="coverage",
                status=SectionStatus.PASS,
                reason_codes=("full_coverage",),
                checked_count=1,
                issue_count=0,
            ),
            metrics=CoverageMetrics(
                source_count=1,
                parsed_records=1,
                effective_entities=1,
                comparable_links=1,
                uncovered_segments=0,
                applicable_queries=1,
            ),
            issues=(
                IssueRef(
                    code="high_risk_removed",
                    section="privacy",
                    severity="info",
                    source=1,
                    record=1,
                    line=1,
                    span=TextSpan(start=0, end=10),
                    category=FindingCategory.CREDENTIAL,
                    rule_id="cred.auth_header",
                ),
            ),
            issue_count=1,
            limited=False,
        )

        public_blob = json.dumps(
            {
                "source": source.to_public_dict(),
                "record": record.to_public_dict(),
                "finding": finding.to_public_dict(),
                "decision": decision.to_public_dict(),
                "report": report.to_public_dict(),
            },
            ensure_ascii=False,
        )
        repr_blob = "\n".join(
            [repr(source), repr(record), repr(finding), repr(decision), repr(report)]
        )

        for key, marker in sentinels.items():
            with self.subTest(sentinel=key):
                self.assertNotIn(marker, public_blob)
                self.assertNotIn(marker, repr_blob)

    def test_v2_01_01_exit_code_priority_and_all_na_rejection(self):
        self.assertEqual(
            compute_exit_code(SectionStatus.ERROR, SectionStatus.FAIL, SectionStatus.REVIEW),
            ExitCode.ERROR,
        )
        self.assertEqual(
            compute_exit_code(SectionStatus.FAIL, SectionStatus.REVIEW, SectionStatus.PASS),
            ExitCode.FAIL,
        )
        self.assertEqual(
            compute_exit_code(SectionStatus.PASS, SectionStatus.REVIEW, SectionStatus.NA),
            ExitCode.REVIEW,
        )
        self.assertEqual(
            compute_exit_code(SectionStatus.PASS, SectionStatus.NA, SectionStatus.PASS),
            ExitCode.PASS,
        )
        # All NA cannot pass.
        self.assertEqual(
            compute_exit_code(SectionStatus.NA, SectionStatus.NA, SectionStatus.NA),
            ExitCode.REVIEW,
        )


if __name__ == "__main__":
    unittest.main()
