"""Read-only public file allowlist; never opens a file or traverses exclusions.

Excluded directories represent entire pruned subtrees. Counts describe included
files and excluded entries, not a census of private files inside those trees.
All links (including Windows directory junctions) are excluded. This is a local
inventory, not permission to publish, stage or upload any file.
"""

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import sys


PUBLIC_FILES = frozenset({
    "LICENSE", "README.md", "pyproject.toml", "scripts/v2_tasks.py",
    "docs/TraceVeil-v2-plan.zh-CN.md", "docs/v2/tasks-01-04.zh-CN.md",
    "docs/v2/tasks-05-09.zh-CN.md", "docs/v2/dual.zh-CN.md", "docs/v2/start.zh-CN.md",
    "docs/v2/getting-started.zh-CN.md", "docs/v2/feedback-template.zh-CN.md",
    "docs/v2/trial-log-template.zh-CN.md", "docs/v2/contest-checklist-template.zh-CN.md",
    "src/traceveil/v2/data/case504/gateway.jsonl",
    "src/traceveil/v2/data/case504/app.jsonl",
    "src/traceveil/v2/data/case504/gateway_noid.jsonl",
    "src/traceveil/v2/data/case504/app_noid.jsonl",
    "src/traceveil/v2/data/case504/ground_truth.json",
    "src/traceveil/v2/data/demo_share_v1.md", "src/traceveil/v2/data/demo_share_v1.jsonl",
})
EXCLUDED_COMPONENTS = frozenset({
    "collaboration", "artifacts", "research", "__pycache__", "dist", "build",
    "node_modules", "logs", "sessions", "venv", "env",
})


def _blocked(parts):
    return any(part.startswith(".") or part.lower() in EXCLUDED_COMPONENTS for part in parts)


def allowed_public_path(relative):
    """Decide from a relative POSIX path alone; unknown paths default to False."""
    text = str(relative)
    path = PurePosixPath(text)
    if path.is_absolute() or "\\" in text or not path.parts or _blocked(path.parts):
        return False
    if text in PUBLIC_FILES:
        return True
    parts = path.parts
    if len(parts) >= 3 and parts[:2] == ("src", "traceveil") and path.suffix == ".py":
        return True
    if len(parts) == 2 and parts[0] == "tests" and path.name.startswith("test_") and path.suffix == ".py":
        return True
    return len(parts) == 2 and ((parts[0] == "schemas" and path.suffix == ".json") or
                                (parts[0] == "examples" and path.suffix == ".jsonl"))


def _allowed_directory(relative):
    parts = PurePosixPath(relative).parts
    if _blocked(parts):
        return False
    if relative in {"src", "tests", "schemas", "examples", "scripts", "docs", "docs/v2"}:
        return True
    return len(parts) >= 2 and parts[:2] == ("src", "traceveil")


def _is_link(path):
    # lstat's reparse bit also covers junctions on Python 3.11, which has no
    # Path.is_junction(). Never follow one merely because is_symlink() is False.
    return path.is_symlink() or bool(getattr(path.lstat(), "st_file_attributes", 0) & 0x400)


def link_rejection_reason(path, root):
    """Reject links before traversal, with a distinct outside-root diagnosis."""
    if not _is_link(path):
        return None
    try:
        target = path.resolve(strict=True)
    except (OSError, RuntimeError):
        return "unresolved_link"
    return "link_excluded" if target.is_relative_to(root) else "link_outside_root"


def scan_public_manifest(root, *, link_checker=None):
    """Inspect only paths/metadata under an explicitly selected repository.

    link_checker(path, canonical_root) may return an exclusion reason or None;
    it is an optional test seam for hosts without symlink creation privileges.
    No Git repository, initial commit or file contents are required.
    """
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("manifest_root_not_directory")
    checker = link_checker or link_rejection_reason
    included, excluded = [], []
    complete = True

    def exclude(relative, reason):
        excluded.append({"path": relative, "reason": reason})

    def walk(directory):
        nonlocal complete
        try:
            with os.scandir(directory) as entries:
                ordered = sorted(entries, key=lambda item: item.name)
        except OSError:
            relative = directory.relative_to(root).as_posix()
            exclude(relative + "/", "unreadable_directory")
            complete = False
            return
        for entry in ordered:
            path = directory / entry.name
            relative = path.relative_to(root).as_posix()
            try:
                is_directory = entry.is_dir(follow_symlinks=False)
                reason = checker(path, root)
                if reason:
                    exclude(relative + ("/" if is_directory else ""), reason)
                elif is_directory:
                    if _allowed_directory(relative):
                        walk(path)
                    else:
                        exclude(relative + "/", "subtree_excluded")
                elif entry.is_file(follow_symlinks=False) and allowed_public_path(relative):
                    included.append(relative)
                else:
                    exclude(relative, "not_allowlisted")
            except OSError:
                exclude(relative, "unreadable_entry")
                complete = False

    walk(root)
    included.sort()
    excluded.sort(key=lambda item: item["path"])
    return {
        "format": "traceveil-public-manifest-v1", "complete": complete,
        "included": included, "excluded": excluded,
        "counts": {"included_files": len(included), "excluded_entries": len(excluded)},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read-only inventory of explicitly public project paths.")
    parser.add_argument("root", nargs="?", default=".")
    args = parser.parse_args(argv)
    try:
        result = scan_public_manifest(args.root)
    except (OSError, ValueError, RuntimeError):
        sys.stderr.write('{"error":{"code":"manifest_input_error"}}\n')
        return 2
    sys.stdout.write(json.dumps(result, ensure_ascii=True, indent=2) + "\n")
    return 0 if result["complete"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
