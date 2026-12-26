"""Read-only local pre-submission preflight checklist (V2-05-04).

Design invariants:
- Strictly read-only: NEVER commits, initializes repos, modifies git remotes,
  or edits git config.
- Verifies local repository entrypoints, version consistency across
  ``pyproject.toml`` / ``__init__.py`` / ``cli.py``, relative Markdown links,
  task index availability, and distribution boundary (ensuring internal
  collaboration tooling like ``.concord/`` or planning notes are not packaged
  into ``src/traceveil/``).
- External links, remotes, and registration receipts strictly require explicit
  human-supplied records and default to ``pending_confirmation`` when absent.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from pathlib import Path
import re
import subprocess
from typing import Any, Mapping, Sequence

_PYPROJECT_VER_RE = re.compile(r'(?m)^version\s*=\s*"([^"]+)"')
_INIT_VER_RE = re.compile(r'(?m)^__version__\s*=\s*"([^"]+)"')
_CLI_VER_RE = re.compile(r'version\s*=\s*"traceveil\s+([^"]+)"')
_MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)")

REQUIRED_LOCAL_ENTRYPOINTS: tuple[str, ...] = (
    "README.md",
    "pyproject.toml",
    "src/traceveil/__init__.py",
    "src/traceveil/cli.py",
    "scripts/v2_tasks.py",
    "docs/TraceVeil-v2-plan.zh-CN.md",
    "docs/v2/tasks-01-04.zh-CN.md",
    "docs/v2/tasks-05-09.zh-CN.md",
    "docs/v2/quickstart.en.md",
    "docs/v2/90s-walkthrough.zh-CN.md",
    "docs/v2/report-contract-v1.zh-CN.md",
    "docs/v2/contest-checklist-template.zh-CN.md",
)

FORBIDDEN_PACKAGED_IN_SRC: tuple[str, ...] = (
    ".concord",
    "ANTIGRAVITY_BRIEF.md",
    "CODEX_BRIEF.md",
    "dual.zh-CN.md",
    "launcher.zh-CN.md",
)


@dataclass(frozen=True, slots=True)
class PreflightItem:
    """One auditable pre-submission check item."""

    check_id: str
    status: str  # "pass" | "fail" | "pending_confirmation"
    code: str
    fix_hint: str

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "status": self.status,
            "code": self.code,
            "fix_hint": self.fix_hint,
        }


def _check_relative_links(root: Path, md_files: Sequence[Path]) -> list[str]:
    broken: list[str] = []
    for md in md_files:
        if not md.exists():
            continue
        text = md.read_text(encoding="utf-8", errors="replace")
        for match in _MD_LINK_RE.finditer(text):
            target = match.group(1).strip()
            if not target or target.startswith(("http://", "https://", "mailto:", "file://", "#")):
                continue
            resolved = (md.parent / target).resolve()
            try:
                resolved.relative_to(root.resolve())
            except ValueError:
                broken.append(f"{md.relative_to(root).as_posix()}->{target}")
                continue
            if not resolved.exists():
                broken.append(f"{md.relative_to(root).as_posix()}->{target}")
    return broken


def _read_only_git_status(root: Path) -> tuple[bool, bool]:
    """Return (has_head, has_remote) strictly via read-only git inspection."""
    if not (root / ".git").exists():
        return False, False
    try:
        head = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=10,
        )
        has_head = head.returncode == 0
    except OSError:
        has_head = False
    try:
        rem = subprocess.run(
            ["git", "remote"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=10,
        )
        has_remote = rem.returncode == 0 and bool(rem.stdout.strip())
    except OSError:
        has_remote = False
    return has_head, has_remote


def run_preflight_check(
    repo_root: Path | str,
    *,
    human_receipts: Mapping[str, str] | None = None,
    check_date: str | None = None,
    verified_platforms: Sequence[str] = ("Windows Python 3.13",),
    unverified_platforms: Sequence[str] = ("Linux", "macOS"),
) -> dict[str, Any]:
    """Run read-only pre-submission checklist on ``repo_root`` without altering Git state."""
    root = Path(repo_root)
    items: list[PreflightItem] = []

    # 1. README entrypoint.
    readme_path = root / "README.md"
    if readme_path.is_file() and readme_path.read_text(encoding="utf-8", errors="replace").strip():
        items.append(PreflightItem("readme", "pass", "readme_present", ""))
    else:
        items.append(
            PreflightItem(
                "readme",
                "fail",
                "missing_readme",
                "Add or restore non-empty README.md at repository root.",
            )
        )

    # 2. Local declared entrypoints & task index.
    missing_entries = [rel for rel in REQUIRED_LOCAL_ENTRYPOINTS if not (root / rel).is_file()]
    if not missing_entries:
        items.append(PreflightItem("local_entrypoints", "pass", "all_entrypoints_present", ""))
    else:
        items.append(
            PreflightItem(
                "local_entrypoints",
                "fail",
                "missing_local_entrypoints",
                f"Restore missing declared files: {', '.join(missing_entries)}",
            )
        )

    # 3. Version consistency across pyproject.toml, __init__.py, and cli.py.
    versions: dict[str, str | None] = {}
    pyproj = root / "pyproject.toml"
    init_py = root / "src/traceveil/__init__.py"
    cli_py = root / "src/traceveil/cli.py"
    versions["pyproject"] = (
        m.group(1)
        if pyproj.is_file() and (m := _PYPROJECT_VER_RE.search(pyproj.read_text(encoding="utf-8", errors="replace")))
        else None
    )
    versions["init"] = (
        m.group(1)
        if init_py.is_file() and (m := _INIT_VER_RE.search(init_py.read_text(encoding="utf-8", errors="replace")))
        else None
    )
    versions["cli"] = (
        m.group(1)
        if cli_py.is_file() and (m := _CLI_VER_RE.search(cli_py.read_text(encoding="utf-8", errors="replace")))
        else None
    )
    unique_vers = {v for v in versions.values() if v is not None}
    if len(unique_vers) == 1 and all(v is not None for v in versions.values()):
        items.append(PreflightItem("version_consistency", "pass", "versions_aligned", ""))
        declared_version = next(iter(unique_vers))
    else:
        items.append(
            PreflightItem(
                "version_consistency",
                "fail",
                "version_mismatch_or_stale",
                "Align version strings across pyproject.toml, src/traceveil/__init__.py, and src/traceveil/cli.py.",
            )
        )
        declared_version = versions.get("pyproject") or "unknown"

    # 4. Relative Markdown links check.
    _INTERNAL_DOCS = frozenset({"launcher.zh-CN.md", "dual.zh-CN.md", "start.zh-CN.md"})
    md_targets = [root / "README.md", root / "ROADMAP.md"]
    docs_v2 = root / "docs/v2"
    if docs_v2.is_dir():
        md_targets.extend(
            p for p in sorted(docs_v2.glob("*.md")) if p.name not in _INTERNAL_DOCS
        )
    broken_links = _check_relative_links(root, md_targets)
    if not broken_links:
        items.append(PreflightItem("markdown_links", "pass", "all_local_links_valid", ""))
    else:
        items.append(
            PreflightItem(
                "markdown_links",
                "fail",
                "broken_markdown_links",
                f"Fix broken relative Markdown links ({len(broken_links)} found).",
            )
        )

    # 5. Distribution boundary check (no internal briefs/collab tools inside src/traceveil).
    src_pkg = root / "src/traceveil"
    leaked_pkg_items: list[str] = []
    if src_pkg.is_dir():
        for p in src_pkg.rglob("*"):
            if p.name in FORBIDDEN_PACKAGED_IN_SRC:
                leaked_pkg_items.append(p.relative_to(root).as_posix())
    if not leaked_pkg_items:
        items.append(PreflightItem("distribution_boundary", "pass", "package_tree_clean", ""))
    else:
        items.append(
            PreflightItem(
                "distribution_boundary",
                "fail",
                "internal_tooling_in_package",
                "Remove internal collaboration/planning files from src/traceveil before building release.",
            )
        )

    # 6. Read-only Git HEAD & remote check (never mutates git state!).
    has_head, has_remote = _read_only_git_status(root)
    if has_head:
        items.append(PreflightItem("git_head", "pass", "local_head_present", ""))
    else:
        items.append(
            PreflightItem(
                "git_head",
                "pending_confirmation",
                "missing_local_head",
                "No local Git HEAD commit yet; author must explicitly review and create initial commit.",
            )
        )
    if has_remote:
        items.append(PreflightItem("git_remote", "pass", "git_remote_configured", ""))
    else:
        items.append(
            PreflightItem(
                "git_remote",
                "pending_confirmation",
                "missing_git_remote",
                "No Git remote configured; author must explicitly attach remote repository.",
            )
        )

    # 7. Human-supplied external receipts (registration / school confirmation / public repo URL).
    receipts = dict(human_receipts or {})
    required_receipt_keys = ("registration_receipt", "public_repo_url")
    missing_receipts = [k for k in required_receipt_keys if not str(receipts.get(k, "")).strip()]
    if not missing_receipts:
        items.append(PreflightItem("human_receipts", "pass", "receipts_supplied_by_owner", ""))
    else:
        items.append(
            PreflightItem(
                "human_receipts",
                "pending_confirmation",
                "missing_human_receipts",
                f"Owner must supply external receipts manually: {', '.join(missing_receipts)}",
            )
        )

    statuses = {it.status for it in items}
    overall = "fail" if "fail" in statuses else ("pending_confirmation" if "pending_confirmation" in statuses else "pass")

    return {
        "format": "traceveil-v2-preflight-v1",
        "version": 1,
        "check_date": check_date or date.today().isoformat(),
        "declared_version": declared_version,
        "overall_status": overall,
        "platforms": {
            "verified_local": list(verified_platforms),
            "unverified": list(unverified_platforms),
        },
        "items": [it.to_public_dict() for it in items],
        "broken_link_count": len(broken_links),
        "missing_entrypoint_count": len(missing_entries),
    }
