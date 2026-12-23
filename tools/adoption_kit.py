"""Anonymized first-run & 14-day reuse observation aggregator (V2-04-09).

Design invariants:
- Accepts strictly anonymized participant IDs and fixed event/friction codes;
  rejects any input-content or personal-data fields.
- Deduplicates repeated (participant_id, event_type) records deterministically.
- On empty data returns status='no_real_data', completion_rate=None,
  reuse_rate=None, and adoption_claimed=False (never fabricates pass rates or
  claims user adoption).
- Strictly separates synthetic test observations from real observation totals.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Mapping, Sequence

ALLOWED_EVENT_TYPES: frozenset[str] = frozenset({"install", "first_use", "reuse_14d"})
ALLOWED_EXEC_PATHS: frozenset[str] = frozenset({"source_tree", "installed_wheel"})
_PARTICIPANT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{2,24}$")
_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_FORBIDDEN_FIELDS: frozenset[str] = frozenset(
    {"raw_input", "log_text", "content", "email", "name", "path", "file_path", "token"}
)


class AdoptionObservationError(ValueError):
    """Fixed-code validation error for observation logs."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class ObservationRecord:
    """One strictly anonymized trial/reuse observation event (zero input content)."""

    participant_id: str
    event_type: str
    succeeded: bool
    exec_path: str = "installed_wheel"
    friction_code: str | None = None
    day_offset: int = 0
    synthetic_test: bool = False

    def __post_init__(self) -> None:
        if type(self.participant_id) is not str or not _PARTICIPANT_ID_RE.fullmatch(self.participant_id):
            raise AdoptionObservationError("invalid_participant_id")
        if self.event_type not in ALLOWED_EVENT_TYPES:
            raise AdoptionObservationError("invalid_event_type")
        if type(self.succeeded) is not bool:
            raise AdoptionObservationError("invalid_succeeded_flag")
        if self.exec_path not in ALLOWED_EXEC_PATHS:
            raise AdoptionObservationError("invalid_exec_path")
        if self.friction_code is not None:
            if type(self.friction_code) is not str or not _CODE_RE.fullmatch(self.friction_code):
                raise AdoptionObservationError("invalid_friction_code")
        if type(self.day_offset) is not int or self.day_offset < 0:
            raise AdoptionObservationError("invalid_day_offset")
        if type(self.synthetic_test) is not bool:
            raise AdoptionObservationError("invalid_synthetic_flag")


def parse_observation_dict(raw: Mapping[str, Any]) -> ObservationRecord:
    if not isinstance(raw, Mapping):
        raise AdoptionObservationError("observation_not_mapping")
    if set(raw) & _FORBIDDEN_FIELDS:
        raise AdoptionObservationError("forbidden_personal_or_input_field")
    allowed = {
        "participant_id",
        "event_type",
        "succeeded",
        "exec_path",
        "friction_code",
        "day_offset",
        "synthetic_test",
    }
    if set(raw) - allowed:
        raise AdoptionObservationError("unexpected_observation_field")
    return ObservationRecord(
        participant_id=raw.get("participant_id", ""),
        event_type=raw.get("event_type", ""),
        succeeded=raw.get("succeeded", False),
        exec_path=raw.get("exec_path", "installed_wheel"),
        friction_code=raw.get("friction_code"),
        day_offset=raw.get("day_offset", 0),
        synthetic_test=raw.get("synthetic_test", False),
    )


def summarize_reuse_observations(
    records: Sequence[ObservationRecord],
    *,
    allow_synthetic: bool = False,
) -> dict[str, Any]:
    """Aggregate deduplicated anonymized install/first-use/reuse observations.

    When ``allow_synthetic=False`` (default for real stats), any ``synthetic_test=True``
    records are strictly excluded so fictional test data can never pollute real metrics.
    """
    filtered: list[ObservationRecord] = []
    excluded_synthetic = 0
    for rec in records:
        if not isinstance(rec, ObservationRecord):
            raise AdoptionObservationError("invalid_observation_record")
        if rec.synthetic_test and not allow_synthetic:
            excluded_synthetic += 1
            continue
        filtered.append(rec)

    if not filtered:
        return {
            "status": "no_real_data",
            "synthetic_mode": allow_synthetic,
            "adoption_claimed": False,
            "excluded_synthetic_records": excluded_synthetic,
            "raw_records": 0,
            "duplicate_records_ignored": 0,
            "unique_participants": 0,
            "installed_participants": 0,
            "completed_first_use": 0,
            "reused_participants": 0,
            "first_use_completion_rate": None,
            "reuse_rate_among_completed": None,
            "friction_counts": {},
            "by_exec_path": {},
        }

    # Deduplicate by (participant_id, event_type), keeping first recorded outcome
    # (or upgrading to succeeded=True only if the participant later succeeded after retry).
    dedup: dict[tuple[str, str], ObservationRecord] = {}
    duplicates = 0
    for rec in filtered:
        key = (rec.participant_id, rec.event_type)
        if key in dedup:
            duplicates += 1
            if not dedup[key].succeeded and rec.succeeded:
                dedup[key] = rec
        else:
            dedup[key] = rec

    participants = sorted({rec.participant_id for rec in dedup.values()})
    installed = {
        rec.participant_id
        for rec in dedup.values()
        if rec.event_type == "install" and rec.succeeded
    }
    completed = {
        rec.participant_id
        for rec in dedup.values()
        if rec.event_type == "first_use" and rec.succeeded
    }
    reused = {
        rec.participant_id
        for rec in dedup.values()
        if rec.event_type == "reuse_14d" and rec.succeeded and rec.day_offset <= 14
    }

    friction_counts: dict[str, int] = {}
    by_exec_path: dict[str, int] = {}
    for rec in dedup.values():
        by_exec_path[rec.exec_path] = by_exec_path.get(rec.exec_path, 0) + 1
        if rec.friction_code:
            friction_counts[rec.friction_code] = friction_counts.get(rec.friction_code, 0) + 1

    total_p = len(participants)
    comp_n = len(completed)
    reuse_n = len(reused)

    return {
        "status": "synthetic_test_summary" if allow_synthetic else "real_observation_summary",
        "synthetic_mode": allow_synthetic,
        "adoption_claimed": (not allow_synthetic) and comp_n > 0,
        "excluded_synthetic_records": excluded_synthetic,
        "raw_records": len(filtered),
        "duplicate_records_ignored": duplicates,
        "unique_participants": total_p,
        "installed_participants": len(installed),
        "completed_first_use": comp_n,
        "reused_participants": reuse_n,
        "first_use_completion_rate": (comp_n / total_p) if total_p > 0 else None,
        "reuse_rate_among_completed": (reuse_n / comp_n) if comp_n > 0 else None,
        "friction_counts": dict(sorted(friction_counts.items())),
        "by_exec_path": dict(sorted(by_exec_path.items())),
    }
