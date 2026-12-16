"""Independent Python traceback order, multiplicity, path-identity, and chain verifier (V2-03-08).

Design invariants:
- Independently parses the original traceback ``Source`` via ``parse_python_traceback``
  and compares it directly against parsed final candidate bytes from ``V2-03-05``
  without reading any generator mapping table or renderer intermediate state.
- Compares ordered frames by position (``chain_index``, ``frame_index``, ``line``,
  ``function``), recursion multiplicity, strict 1-to-1 file-identity equivalence
  (preventing two distinct same-basename files from collapsing onto one alias),
  and full exception chain / terminal exception type.
- Incomplete source tracebacks escalate to ``SectionStatus.REVIEW``; unrequested
  cross-file request correlation is explicitly reported as ``SectionStatus.NA``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .adapter_traceback import parse_python_traceback
from .candidate_parser import ParsedExternalCandidate
from .contracts import (
    IssueRef,
    RecordKind,
    SectionResult,
    SectionStatus,
    Source,
)


@dataclass(frozen=True, slots=True)
class TracebackVerificationResult:
    """Public-safe result of independent traceback semantic verification."""

    section: SectionResult
    request_correlation_status: SectionStatus
    issues: tuple[IssueRef, ...]
    compared_frames: int
    compared_exceptions: int

    @property
    def status(self) -> SectionStatus:
        return self.section.status

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "section": self.section.to_public_dict(),
            "request_correlation_status": str(self.request_correlation_status),
            "compared_frames": self.compared_frames,
            "compared_exceptions": self.compared_exceptions,
            "issues": [issue.to_public_dict() for issue in self.issues],
        }


def _candidate_file_identity(fields: Any) -> str | None:
    fid = fields.get("file_id")
    if type(fid) is str and fid:
        return fid
    fname = fields.get("file")
    if type(fname) is str and fname:
        return fname
    return None


def verify_traceback_chain(
    source: Source,
    parsed_candidate: ParsedExternalCandidate,
) -> TracebackVerificationResult:
    """Independently verify ordered frames, line numbers, recursion count, and exception chain."""
    if parsed_candidate.status is SectionStatus.ERROR:
        issue = IssueRef(code="candidate_unreadable", section="utility", severity="error")
        return TracebackVerificationResult(
            section=SectionResult(
                name="utility",
                status=SectionStatus.ERROR,
                reason_codes=("candidate_unreadable",),
                checked_count=0,
                issue_count=1,
            ),
            request_correlation_status=SectionStatus.NA,
            issues=(issue,),
            compared_frames=0,
            compared_exceptions=0,
        )

    parsed_src = parse_python_traceback(source)
    if parsed_src.status is not SectionStatus.PASS or not parsed_src.frames or not parsed_src.exceptions:
        issue = IssueRef(
            code="incomplete_source_traceback",
            section="utility",
            severity="review",
            source=source.source_id,
        )
        return TracebackVerificationResult(
            section=SectionResult(
                name="utility",
                status=SectionStatus.REVIEW,
                reason_codes=("incomplete_source_traceback",),
                checked_count=len(parsed_src.frames),
                issue_count=1,
            ),
            request_correlation_status=SectionStatus.NA,
            issues=(issue,),
            compared_frames=0,
            compared_exceptions=0,
        )

    if parsed_candidate.envelope_format is None:
        issue = IssueRef(
            code="unsupported_candidate_format",
            section="utility",
            severity="review",
            source=source.source_id,
        )
        return TracebackVerificationResult(
            section=SectionResult(
                name="utility",
                status=SectionStatus.REVIEW,
                reason_codes=("unsupported_candidate_format",),
                checked_count=0,
                issue_count=1,
            ),
            request_correlation_status=SectionStatus.NA,
            issues=(issue,),
            compared_frames=0,
            compared_exceptions=0,
        )

    cand_frames = [
        rec
        for rec in parsed_candidate.records
        if rec.kind == str(RecordKind.TRACEBACK_FRAME) and rec.source == source.source_id
    ]
    cand_excs = [
        rec
        for rec in parsed_candidate.records
        if rec.kind == str(RecordKind.TRACEBACK_EXCEPTION) and rec.source == source.source_id
    ]

    src_frames = parsed_src.frames
    src_excs = parsed_src.exceptions
    issues: list[IssueRef] = []

    # 1. Check exact frame count (captures dropped frames, extra frames, and recursion multiplicity).
    if len(cand_frames) != len(src_frames):
        issues.append(
            IssueRef(
                code="traceback_frame_count_mismatch",
                section="utility",
                severity="fail",
                source=source.source_id,
            )
        )

    # 2. Check ordered frame-by-frame equivalence and strict 1-to-1 path identity bijection.
    fwd_file_map: dict[str, str] = {}
    rev_file_map: dict[str, str] = {}
    compared_frames = min(len(src_frames), len(cand_frames))

    for sf, cf in zip(src_frames, cand_frames):
        f = cf.fields
        if f.get("chain_index") != sf.chain_index:
            issues.append(
                IssueRef(
                    code="traceback_chain_index_changed",
                    section="utility",
                    severity="fail",
                    source=cf.source,
                    record=cf.record,
                    line=cf.line_number,
                )
            )
        if f.get("frame_index") != sf.frame_index:
            issues.append(
                IssueRef(
                    code="traceback_frame_order_changed",
                    section="utility",
                    severity="fail",
                    source=cf.source,
                    record=cf.record,
                    line=cf.line_number,
                )
            )
        cand_line = f.get("line")
        if type(cand_line) is not type(sf.line) or cand_line != sf.line:
            issues.append(
                IssueRef(
                    code="traceback_line_changed",
                    section="utility",
                    severity="fail",
                    source=cf.source,
                    record=cf.record,
                    line=cf.line_number,
                )
            )
        if f.get("function") != sf.function:
            issues.append(
                IssueRef(
                    code="traceback_function_changed",
                    section="utility",
                    severity="fail",
                    source=cf.source,
                    record=cf.record,
                    line=cf.line_number,
                )
            )

        cand_fid = _candidate_file_identity(f)
        if cand_fid is None:
            issues.append(
                IssueRef(
                    code="traceback_file_identity_missing",
                    section="utility",
                    severity="fail",
                    source=cf.source,
                    record=cf.record,
                    line=cf.line_number,
                )
            )
        else:
            prev_cand = fwd_file_map.get(sf.file_id)
            if prev_cand is not None and prev_cand != cand_fid:
                issues.append(
                    IssueRef(
                        code="traceback_file_identity_split",
                        section="utility",
                        severity="fail",
                        source=cf.source,
                        record=cf.record,
                        line=cf.line_number,
                    )
                )
            prev_src = rev_file_map.get(cand_fid)
            if prev_src is not None and prev_src != sf.file_id:
                issues.append(
                    IssueRef(
                        code="traceback_file_identity_merged",
                        section="utility",
                        severity="fail",
                        source=cf.source,
                        record=cf.record,
                        line=cf.line_number,
                    )
                )
            fwd_file_map.setdefault(sf.file_id, cand_fid)
            rev_file_map.setdefault(cand_fid, sf.file_id)

    # 3. Check full exception chain and terminal exception.
    if len(cand_excs) != len(src_excs):
        issues.append(
            IssueRef(
                code="traceback_exception_count_mismatch",
                section="utility",
                severity="fail",
                source=source.source_id,
            )
        )

    compared_excs = min(len(src_excs), len(cand_excs))
    for se, ce in zip(src_excs, cand_excs):
        f = ce.fields
        if f.get("chain_index") != se.chain_index:
            issues.append(
                IssueRef(
                    code="traceback_chain_index_changed",
                    section="utility",
                    severity="fail",
                    source=ce.source,
                    record=ce.record,
                    line=ce.line_number,
                )
            )
        if f.get("relation") != se.relation:
            issues.append(
                IssueRef(
                    code="traceback_exception_relation_changed",
                    section="utility",
                    severity="fail",
                    source=ce.source,
                    record=ce.record,
                    line=ce.line_number,
                )
            )
        if f.get("exception_type") != se.exception_type:
            issues.append(
                IssueRef(
                    code="traceback_exception_type_changed",
                    section="utility",
                    severity="fail",
                    source=ce.source,
                    record=ce.record,
                    line=ce.line_number,
                )
            )

    if cand_excs and src_excs:
        if cand_excs[-1].fields.get("exception_type") != src_excs[-1].exception_type:
            issues.append(
                IssueRef(
                    code="traceback_terminal_exception_changed",
                    section="utility",
                    severity="fail",
                    source=cand_excs[-1].source,
                    record=cand_excs[-1].record,
                    line=cand_excs[-1].line_number,
                )
            )

    status = SectionStatus.FAIL if issues else SectionStatus.PASS
    reason_codes = tuple(dict.fromkeys(i.code for i in issues)) if issues else ("traceback_chain_preserved",)

    return TracebackVerificationResult(
        section=SectionResult(
            name="utility",
            status=status,
            reason_codes=reason_codes,
            checked_count=compared_frames + compared_excs,
            issue_count=len(issues),
        ),
        request_correlation_status=SectionStatus.NA,
        issues=tuple(issues),
        compared_frames=compared_frames,
        compared_exceptions=compared_excs,
    )
