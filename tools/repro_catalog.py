"""Local-only reproduction catalog & public material draft generator (V2-09-02).

Design invariants:
- Generates a strictly local catalog separated into five sections:
  ``technical_reproduction``, ``synthetic_statistics``, ``authorized_cases``,
  ``personal_contributions``, and ``pending_verification``.
- Every measured entry carries ``item_id``, ``version``, and reproducible
  ``command``; synthetic examples can NEVER mix into real score buckets.
- Optional attachments (``04-10`` desktop bundle, ``06-08`` external tool,
  ``07-04`` perf fix, ``08-02`` package audit) are explicitly listed as missing
  under ``pending_verification`` whenever omitted.
- Strictly blocks private notes, unauthorized attachments, duplicate IDs,
  broken relative links, and directory traversal outside ``repo_root``.
- Never fills registration receipts, external authorizations, or award claims.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

OPTIONAL_INTEGRATION_SLOTS: tuple[str, ...] = (
    "V2-04-10_desktop_bundle",
    "V2-06-08_third_party_tool",
    "V2-07-04_perf_fix",
    "V2-08-02_package_audit",
)

_PRIVATE_MARKERS: tuple[str, ...] = (
    ".concord",
    "antigravity_brief",
    "codex_brief",
    "launcher.zh-cn",
    "private_note",
)


class CatalogError(ValueError):
    """Fixed-code catalog validation error."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class EvidenceArtifact:
    """One traceable local evidence entry for the reproduction catalog."""

    item_id: str
    section: str  # "technical_reproduction" | "synthetic_statistics" | "authorized_cases"
    version: str
    command: str
    artifact_relpath: str | None = None
    slot: str | None = None
    synthetic: bool = True
    authorized: bool = True
    private_note: bool = False
    summary: Mapping[str, Any] = field(default_factory=dict)


def _validate_relpath(repo_root: Path, relpath: str) -> str:
    if not relpath or not isinstance(relpath, str):
        raise CatalogError("invalid_artifact_path")
    low = relpath.lower().replace("\\", "/")
    for marker in _PRIVATE_MARKERS:
        if marker in low:
            raise CatalogError("private_note_forbidden")
    p = Path(relpath)
    if p.is_absolute() or ".." in p.parts:
        raise CatalogError("path_traversal_forbidden")
    resolved_root = repo_root.resolve()
    resolved = (resolved_root / p).resolve()
    try:
        resolved.relative_to(resolved_root)
    except ValueError:
        raise CatalogError("path_traversal_forbidden") from None
    if not resolved.exists():
        raise CatalogError("broken_artifact_link")
    return p.as_posix()


def build_reproduction_catalog(
    repo_root: Path | str,
    *,
    candidate_version: str,
    artifacts: Sequence[EvidenceArtifact] = (),
    personal_contribution_note: str = "owner_to_confirm",
) -> dict[str, Any]:
    """Build a strictly local, leak-free reproduction catalog & public draft."""
    root = Path(repo_root)
    seen_ids: set[str] = set()
    supplied_slots: set[str] = set()

    tech_items: list[dict[str, Any]] = []
    synth_items: list[dict[str, Any]] = []
    auth_cases: list[dict[str, Any]] = []

    for item in artifacts:
        if item.private_note:
            raise CatalogError("private_note_forbidden")
        if not item.authorized:
            raise CatalogError("unauthorized_attachment")
        if item.item_id in seen_ids:
            raise CatalogError("duplicate_evidence_item")
        seen_ids.add(item.item_id)

        if not item.version.strip() or not item.command.strip():
            raise CatalogError("missing_traceability_metadata")

        clean_rel: str | None = None
        if item.artifact_relpath is not None:
            clean_rel = _validate_relpath(root, item.artifact_relpath)

        if item.slot:
            supplied_slots.add(item.slot)

        entry = {
            "item_id": item.item_id,
            "version": item.version,
            "command": item.command,
            "artifact_relpath": clean_rel,
            "slot": item.slot,
            "synthetic": item.synthetic,
            "summary": dict(item.summary),
        }

        if item.section == "technical_reproduction":
            tech_items.append(entry)
        elif item.section == "synthetic_statistics":
            if not item.synthetic:
                raise CatalogError("non_synthetic_in_synthetic_section")
            synth_items.append(entry)
        elif item.section == "authorized_cases":
            if item.synthetic:
                raise CatalogError("synthetic_mixed_into_real_scores")
            auth_cases.append(entry)
        else:
            raise CatalogError("unknown_catalog_section")

    missing_slots = [slot for slot in OPTIONAL_INTEGRATION_SLOTS if slot not in supplied_slots]
    pending: list[str] = [f"missing_optional_evidence:{slot}" for slot in missing_slots]
    if not tech_items:
        pending.append("missing_technical_reproduction")
    if not synth_items:
        pending.append("missing_synthetic_statistics")
    if not auth_cases:
        pending.append("no_external_authorized_cases_unverified")
    pending.extend(
        [
            "official_frozen_bench_unverified",
            "linux_and_macos_platforms_unverified",
            "external_registration_and_receipts_owner_only",
        ]
    )

    return {
        "format": "traceveil-v2-repro-catalog-v1",
        "version": 1,
        "local_only": True,
        "candidate_version": candidate_version,
        "registration_status": "pending_owner",
        "authorization_status": "pending_owner",
        "award_claim": "none",
        "technical_reproduction": tech_items,
        "synthetic_statistics": synth_items,
        "authorized_cases": auth_cases,
        "personal_contributions": {
            "note": personal_contribution_note,
            "private_notes_included": False,
        },
        "pending_verification": pending,
    }


def render_catalog_markdown(catalog: Mapping[str, Any]) -> str:
    """Render a clean local Markdown draft of the reproduction catalog."""
    lines = [
        f"# TraceVeil V2 复现目录与公开材料草稿（v{catalog['candidate_version']}）",
        "",
        "> 仅限本地核对草稿：私有手记已隔离，不填写报名回执、外部授权或获奖结论。",
        "",
        "## 1. 技术复现项",
    ]
    tech = catalog["technical_reproduction"]
    if not tech:
        lines.append("- *(暂无已录入技术复现项)*")
    else:
        for item in tech:
            lines.append(f"- `{item['item_id']}` (v{item['version']}): `{item['command']}`")

    lines.extend(["", "## 2. 合成统计（与真实成绩严格隔离）"])
    synth = catalog["synthetic_statistics"]
    if not synth:
        lines.append("- *(暂无已录入合成统计)*")
    else:
        for item in synth:
            lines.append(f"- `{item['item_id']}` (v{item['version']}): `{item['command']}`")

    lines.extend(["", "## 3. 已授权外部案例"])
    auth = catalog["authorized_cases"]
    if not auth:
        lines.append("- *(无已授权外部案例：未核验)*")
    else:
        for item in auth:
            lines.append(f"- `{item['item_id']}` (v{item['version']})")

    lines.extend(["", "## 4. 个人贡献边界"])
    lines.append(f"- {catalog['personal_contributions']['note']}")

    lines.extend(["", "## 5. 待核实与缺失项"])
    for gap in catalog["pending_verification"]:
        lines.append(f"- `{gap}`")

    return "\n".join(lines) + "\n"
