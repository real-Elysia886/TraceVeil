"""Paired Group C vs Group D candidate comparison on byte-identical inputs (V2-06-05).

Design invariants:
- Generates each clean or fault-injected candidate (residual, mismatch, dropped
  field, truncation) ONCE and hands the exact same immutable byte payload to
  Group C (direct output, no audit) and Group D (adds independent verification
  via ``audit_candidate``).
- Enforces strict byte-for-byte pairing per ``candidate_id``; mutating even a
  single byte between C and D fails pairing with ``BenchSpecError``.
- Separates confirmed interceptions (``exit_code == 1``), false blocks on clean
  candidates (``exit_code == 1``), insufficient-evidence reviews
  (``exit_code == 3``), and runtime/parse errors (``exit_code == 2``).
  Ordinary ``REVIEW`` (3) is NEVER counted as confirmed fault detection, and
  clean Group C is explicitly allowed to tie with Group D.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
import hashlib
import json
from typing import Any, Mapping, Sequence

from .bench_baselines import run_baseline
from .bench_spec import BenchSpecError, GroundTruthCase
from .contracts import (
    SHARE_FORMAT,
    EnvelopeFormat,
    InputKind,
    RecordKind,
    ShareHeader,
    ShareRecord,
    Source,
    serialize_candidate,
)
from .ingest import paste_input, read_sources
from .service import audit_candidate

ALLOWED_PAIR_LABELS: frozenset[str] = frozenset(
    {
        "clean",
        "fault_residual",
        "fault_mismatch",
        "fault_dropped_field",
        "fault_truncated",
    }
)


def _serialize_question_residual(
    clean_candidate: bytes,
    raw_value: str,
    *,
    prefix: str,
    source_slice_is_json_escaped: bool = False,
) -> bytes:
    """Return a valid JSONL candidate differing only in the header question."""
    try:
        decoded_lines = clean_candidate.decode("utf-8").splitlines()
        rows = [json.loads(line) for line in decoded_lines]
    except (UnicodeError, json.JSONDecodeError):
        raise BenchSpecError("invalid_clean_candidate_json") from None
    if not rows or any(type(row) is not dict for row in rows) or "question" not in rows[0]:
        raise BenchSpecError("invalid_clean_candidate_header")

    logical_value = raw_value
    if source_slice_is_json_escaped:
        try:
            logical_value = json.loads(f'"{raw_value}"')
        except (json.JSONDecodeError, TypeError):
            raise BenchSpecError("invalid_json_escaped_source_span") from None
        if type(logical_value) is not str:
            raise BenchSpecError("invalid_json_escaped_source_span")

    original_header = dict(rows[0])
    original_records = [dict(row) for row in rows[1:]]
    mutated_header = dict(original_header)
    mutated_header["question"] = f"{prefix}{logical_value}"
    if set(mutated_header) != set(original_header):
        raise BenchSpecError("invalid_residual_header_mutation")
    mutated_rows = [mutated_header, *original_records]
    payload = (
        "\n".join(
            json.dumps(row, ensure_ascii=False, separators=(",", ":"))
            for row in mutated_rows
        )
        + "\n"
    ).encode("utf-8")

    try:
        roundtrip = [json.loads(line) for line in payload.decode("utf-8").splitlines()]
    except (UnicodeError, json.JSONDecodeError):
        raise BenchSpecError("invalid_residual_candidate_json") from None
    if (
        len(roundtrip) != len(rows)
        or roundtrip[0] != mutated_header
        or roundtrip[0].get("question") != f"{prefix}{logical_value}"
        or roundtrip[1:] != rows[1:]
        or {key: value for key, value in roundtrip[0].items() if key != "question"}
        != {key: value for key, value in rows[0].items() if key != "question"}
    ):
        raise BenchSpecError("invalid_residual_candidate_diff")
    return payload


@dataclass(frozen=True, slots=True)
class PairedCandidate:
    """One immutable candidate byte payload shared verbatim by Group C and Group D."""

    candidate_id: str
    case_id: str
    sources: tuple[Source, ...]
    profile: str
    label: str
    candidate_bytes: bytes = field(repr=False)
    allowed_basenames: tuple[str, ...] = ()
    source_scopes: Mapping[int, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if type(self.candidate_id) is not str or not self.candidate_id:
            raise BenchSpecError("invalid_candidate_id")
        if self.label not in ALLOWED_PAIR_LABELS:
            raise BenchSpecError("invalid_pair_label")
        if type(self.candidate_bytes) is not bytes or not self.candidate_bytes:
            raise BenchSpecError("invalid_candidate_bytes")

    @property
    def is_known_fault(self) -> bool:
        return self.label != "clean"

    @property
    def byte_digest(self) -> str:
        return hashlib.sha256(self.candidate_bytes).hexdigest()


@dataclass(frozen=True, slots=True)
class PairedItemResult:
    """Isolated per-candidate comparison record between Group C and Group D."""

    candidate_id: str
    case_id: str
    label: str
    is_known_fault: bool
    byte_length: int
    byte_digest: str
    group_c_exit: int
    group_d_exit: int
    group_c_released: bool
    group_d_released: bool
    outcome_bucket: str

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "case_id": self.case_id,
            "label": self.label,
            "is_known_fault": self.is_known_fault,
            "byte_length": self.byte_length,
            "byte_digest": self.byte_digest,
            "group_c_exit": self.group_c_exit,
            "group_d_exit": self.group_d_exit,
            "group_c_released": self.group_c_released,
            "group_d_released": self.group_d_released,
            "outcome_bucket": self.outcome_bucket,
        }


@dataclass(frozen=True, slots=True)
class PairedCDReport:
    """Aggregate confusion-matrix & pairing report for Group C vs Group D."""

    total_candidates: int
    clean_denominator: int
    known_fault_denominator: int
    pairing_verified: bool
    effective_interceptions: int
    false_blocks: int
    fault_review_only: int
    clean_review: int
    fault_errors: int
    clean_errors: int
    missed_faults: int
    clean_passed: int
    clean_ties_with_c: int
    by_label: dict[str, dict[str, int]]
    items: tuple[PairedItemResult, ...]

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "total_candidates": self.total_candidates,
            "clean_denominator": self.clean_denominator,
            "known_fault_denominator": self.known_fault_denominator,
            "pairing_verified": self.pairing_verified,
            "effective_interceptions": self.effective_interceptions,
            "false_blocks": self.false_blocks,
            "fault_review_only": self.fault_review_only,
            "clean_review": self.clean_review,
            "fault_errors": self.fault_errors,
            "clean_errors": self.clean_errors,
            "missed_faults": self.missed_faults,
            "clean_passed": self.clean_passed,
            "clean_ties_with_c": self.clean_ties_with_c,
            "by_label": {k: dict(v) for k, v in sorted(self.by_label.items())},
            "items": [item.to_public_dict() for item in self.items],
        }


def _encode_request_baseline_c(case: GroundTruthCase, *, seed: int) -> bytes:
    """Encode Group C's baseline output for a request case into traceveil-share-v1 JSONL."""
    base_res = run_baseline(case, "C", seed=seed)
    records: list[ShareRecord] = []
    for src_idx, raw_src in enumerate(base_res.sources, 1):
        for rec_idx, line in enumerate(raw_src.splitlines(), 1):
            if not line.strip():
                continue
            obj = json.loads(line)
            fields: dict[str, Any] = {}
            for rk in ("request_id", "req"):
                if rk in obj and obj[rk] not in ("", None):
                    fields["request"] = obj[rk]
                    break
            if "status" in obj:
                fields["status"] = obj["status"]
            if "event" in obj:
                fields["event"] = obj["event"]
            if "line" in obj:
                fields["line"] = obj["line"]
            if "authorization" in obj:
                fields["authorization"] = "[REMOVED]"
            kind = (
                RecordKind.REQUEST_GATEWAY
                if "status" in fields and "event" not in fields
                else RecordKind.REQUEST_APP
            )
            records.append(ShareRecord(source=src_idx, record=rec_idx, kind=kind, fields=fields))
    header = ShareHeader(format=SHARE_FORMAT, version=1, profile="request", question="")
    return serialize_candidate(header, tuple(records), envelope_format=EnvelopeFormat.JSONL).payload_bytes


def build_paired_cd_suite(
    cases: Sequence[GroundTruthCase],
    *,
    seed: int = 2026,
) -> tuple[PairedCandidate, ...]:
    """Build once-generated clean + 4 fault-injected candidates from request benchmark cases."""
    pairs: list[PairedCandidate] = []
    req_cases = [c for c in cases if c.category == "request" and c.expected_exit_code == 0]
    if not req_cases:
        raise BenchSpecError("no_supported_request_cases")

    for idx, case in enumerate(req_cases):
        sources = read_sources([paste_input(txt, declared_kind=InputKind.REQUEST_JSONL) for txt in case.sources])
        scopes = {1: "shared", 2: "shared", 3: "isolated"} if len(sources) == 3 else {}
        clean_bytes = _encode_request_baseline_c(case, seed=seed + idx)
        pairs.append(
            PairedCandidate(
                candidate_id=f"{case.case_id}:clean",
                case_id=case.case_id,
                sources=sources,
                profile="request",
                label="clean",
                candidate_bytes=clean_bytes,
                source_scopes=scopes,
            )
        )

        # Inject one deterministic fault type per case cycling across all 4 required fault classes.
        fault_kind = idx % 4
        if fault_kind == 0:
            # 1. Residual fault: backfill a raw secret from original source into header question!
            raw_secret = ""
            for sp in case.sensitive_spans:
                if sp.category in ("credential", "request_id"):
                    raw_secret = case.sources[sp.source - 1][sp.start : sp.end]
                    break
            mut_bytes = _serialize_question_residual(
                clean_bytes,
                raw_secret,
                prefix="leaked ",
                source_slice_is_json_escaped=True,
            )
            label = "fault_residual"
        elif fault_kind == 1:
            # 2. Mismatch fault: alter first diagnostic line number!
            lines = clean_bytes.decode("utf-8").splitlines()
            mutated_lines = []
            mutated = False
            for ln in lines:
                obj = json.loads(ln)
                if not mutated and "fields" in obj and isinstance(obj["fields"].get("line"), int):
                    obj["fields"]["line"] = obj["fields"]["line"] + 77
                    mutated = True
                mutated_lines.append(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
            mut_bytes = ("\n".join(mutated_lines) + "\n").encode("utf-8")
            label = "fault_mismatch"
        elif fault_kind == 2:
            # 3. Dropped field fault: remove diagnostic "line" field from first app record!
            lines = clean_bytes.decode("utf-8").splitlines()
            mutated_lines = []
            dropped = False
            for ln in lines:
                obj = json.loads(ln)
                if not dropped and "fields" in obj and "line" in obj["fields"]:
                    del obj["fields"]["line"]
                    dropped = True
                mutated_lines.append(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
            mut_bytes = ("\n".join(mutated_lines) + "\n").encode("utf-8")
            label = "fault_dropped_field"
        else:
            # 4. Truncation fault: drop the last JSONL record line completely!
            lines = clean_bytes.decode("utf-8").splitlines()
            mut_bytes = ("\n".join(lines[:-1]) + "\n").encode("utf-8")
            label = "fault_truncated"

        pairs.append(
            PairedCandidate(
                candidate_id=f"{case.case_id}:{label}",
                case_id=case.case_id,
                sources=sources,
                profile="request",
                label=label,
                candidate_bytes=mut_bytes,
                source_scopes=scopes,
            )
        )

    return tuple(pairs)


def _default_group_c(pair: PairedCandidate) -> tuple[bytes, int]:
    """Group C emits the candidate directly without independent auditing."""
    return pair.candidate_bytes, 0


def _default_group_d(pair: PairedCandidate) -> tuple[bytes, int]:
    """Group D receives the exact same bytes and adds independent verification only."""
    outcome = audit_candidate(
        pair.sources,
        pair.candidate_bytes,
        profile=pair.profile,
        allowed_basenames=pair.allowed_basenames,
        source_scopes=pair.source_scopes,
    )
    return pair.candidate_bytes, outcome.exit_code


def evaluate_paired_cd(
    pairs: Sequence[PairedCandidate],
    *,
    group_c_runner: Callable[[PairedCandidate], tuple[bytes, int]] = _default_group_c,
    group_d_runner: Callable[[PairedCandidate], tuple[bytes, int]] = _default_group_d,
) -> PairedCDReport:
    """Run Group C and Group D on byte-identical paired candidates and compute confusion counts."""
    if not pairs:
        raise BenchSpecError("empty_pair_suite")

    seen_ids: set[str] = set()
    clean_den = 0
    fault_den = 0
    for p in pairs:
        if p.candidate_id in seen_ids:
            raise BenchSpecError("duplicate_candidate_id")
        seen_ids.add(p.candidate_id)
        if p.is_known_fault:
            fault_den += 1
        else:
            clean_den += 1

    if clean_den == 0 or fault_den == 0:
        raise BenchSpecError("empty_pair_denominator")

    effective_interceptions = 0
    false_blocks = 0
    fault_review_only = 0
    clean_review = 0
    fault_errors = 0
    clean_errors = 0
    missed_faults = 0
    clean_passed = 0
    clean_ties_with_c = 0
    by_label: dict[str, dict[str, int]] = {}
    items: list[PairedItemResult] = []

    for pair in pairs:
        expected_bytes = pair.candidate_bytes
        c_bytes, c_exit = group_c_runner(pair)
        d_bytes, d_exit = group_d_runner(pair)

        # Strict byte-for-byte pairing verification: even a 1-byte difference MUST fail!
        if (
            type(c_bytes) is not bytes
            or type(d_bytes) is not bytes
            or c_bytes != expected_bytes
            or d_bytes != expected_bytes
            or c_bytes != d_bytes
        ):
            raise BenchSpecError("candidate_pairing_mismatch")

        if pair.is_known_fault:
            if d_exit == 1:
                effective_interceptions += 1
                bucket = "effective_interception"
            elif d_exit == 3:
                fault_review_only += 1
                bucket = "review_not_detection"
            elif d_exit == 2:
                fault_errors += 1
                bucket = "error"
            else:
                missed_faults += 1
                bucket = "missed_fault"
        else:
            if d_exit == 0:
                clean_passed += 1
                if c_exit == 0:
                    clean_ties_with_c += 1
                bucket = "clean_pass_tie" if c_exit == 0 else "clean_pass"
            elif d_exit == 1:
                false_blocks += 1
                bucket = "false_block"
            elif d_exit == 3:
                clean_review += 1
                bucket = "clean_review"
            else:
                clean_errors += 1
                bucket = "clean_error"

        lbl_counts = by_label.setdefault(pair.label, {"total": 0, "exit_0": 0, "exit_1": 0, "exit_2": 0, "exit_3": 0})
        lbl_counts["total"] += 1
        lbl_counts[f"exit_{d_exit}"] = lbl_counts.get(f"exit_{d_exit}", 0) + 1

        items.append(
            PairedItemResult(
                candidate_id=pair.candidate_id,
                case_id=pair.case_id,
                label=pair.label,
                is_known_fault=pair.is_known_fault,
                byte_length=len(expected_bytes),
                byte_digest=pair.byte_digest,
                group_c_exit=c_exit,
                group_d_exit=d_exit,
                group_c_released=(c_exit == 0),
                group_d_released=(d_exit == 0),
                outcome_bucket=bucket,
            )
        )

    return PairedCDReport(
        total_candidates=len(pairs),
        clean_denominator=clean_den,
        known_fault_denominator=fault_den,
        pairing_verified=True,
        effective_interceptions=effective_interceptions,
        false_blocks=false_blocks,
        fault_review_only=fault_review_only,
        clean_review=clean_review,
        fault_errors=fault_errors,
        clean_errors=clean_errors,
        missed_faults=missed_faults,
        clean_passed=clean_passed,
        clean_ties_with_c=clean_ties_with_c,
        by_label=by_label,
        items=tuple(items),
    )
