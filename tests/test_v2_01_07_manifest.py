"""Read-only manifest checks use synthetic temporary trees, never sessions."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools.manifest import allowed_public_path, link_rejection_reason, scan_public_manifest


PROJECT = Path(__file__).resolve().parents[1]
ALLOWED = (
    ".github/workflows/ci.yml", "tests/provenance_test_support.py", "examples/downstream_ci/ci_gate.py",
    "docs/v2/quickstart.en.md", "examples/maintainer_integration/prepare_bug_report.py",
    "LICENSE", "README.md", "pyproject.toml", "src/traceveil/core.py",
    "src/traceveil/v2/service.py", "tools/manifest.py", "tools/bench_quality.py",
    "src/traceveil/v2/data/report_examples/pass.json", "src/traceveil/v2/data/case504/gateway.jsonl",
    "src/traceveil/v2/data/demo_share_v1.md", "tests/test_demo.py",
    "schemas/request.json", "examples/demo.jsonl", "scripts/v2_tasks.py",
    "docs/TraceVeil-v2-plan.zh-CN.md", "docs/v2/tasks-01-04.zh-CN.md",
    "docs/v2/tasks-05-09.zh-CN.md", "docs/v2/dual.zh-CN.md", "docs/v2/start.zh-CN.md",
)
EXCLUDED = (
    ".github/workflows/other.yml", ".github/workflows/sub/ci.yml", ".github/ci.yml", ".github/private/key.yml",
    "examples/maintainer_integration/other.py", "examples/downstream_ci/private.yml", "tests/other_support.py",
    ".concord/session.md", ".codex/session.md", ".agents/config.json",
    "collaboration/session.md", "artifacts/output.json", "research/private.md",
    "dist/wheel.whl", "build/generated.py", "unknown.txt", ".secret",
    "src/traceveil/__pycache__/core.pyc", "src/traceveil/private.log",
    "src/traceveil/unknown.json", "src/traceveil/v2/data/unknown.jsonl",
    "tests/.hidden.py", "tests/notes.txt", "tests/nested/test_private.py",
    "scripts/unknown.py", "tools/unknown.py", "tools/.hidden.py", "docs/v2/launcher.zh-CN.md",
)


class PublicManifestTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.container = Path(temporary.name)
        self.root = self.container / "project"
        self.root.mkdir()
        for relative in ALLOWED + EXCLUDED:
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"MANIFEST_SYNTHETIC_ONLY\r\n")

    def fingerprint(self):
        return {
            path.relative_to(self.root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in self.root.rglob("*") if path.is_file() and not path.is_symlink()
        }

    def test_exact_allowlist_and_no_initial_git_commit_required(self):
        result = scan_public_manifest(self.root)
        self.assertEqual(result["format"], "traceveil-public-manifest-v1")
        self.assertEqual(result["included"], sorted(ALLOWED))
        self.assertFalse((self.root / ".git").exists())
        self.assertEqual(result["counts"]["included_files"], len(ALLOWED))
        self.assertEqual(result["counts"]["excluded_entries"], len(result["excluded"]))
        self.assertTrue(result["excluded"])
        self.assertTrue(all(set(item) == {"path", "reason"} for item in result["excluded"]))

    def test_unknown_hidden_and_cache_paths_are_excluded_by_default(self):
        for relative in EXCLUDED:
            with self.subTest(relative=relative):
                self.assertFalse(allowed_public_path(relative))
        for relative in ("../README.md", "/README.md", "src/traceveil/.secret/code.py",
                         "src/traceveil/dist/generated.py", "src/traceveil/a.log"):
            with self.subTest(relative=relative):
                self.assertFalse(allowed_public_path(relative))

    def test_checker_reads_no_file_bodies_and_leaves_fingerprints_unchanged(self):
        before = self.fingerprint()
        with patch.object(Path, "open", side_effect=AssertionError("body read forbidden")):
            result = scan_public_manifest(self.root)
        self.assertEqual(result["included"], sorted(ALLOWED))
        self.assertEqual(self.fingerprint(), before)

    def test_excluded_subtrees_are_not_traversed(self):
        real_scandir = os.scandir
        seen = []
        def guarded_scandir(path):
            relative = Path(path).relative_to(self.root).as_posix()
            seen.append(relative)
            self.assertNotIn(relative.split("/")[0], {".concord", ".codex", ".agents", "collaboration",
                                                      "artifacts", "research", "dist", "build"})
            return real_scandir(path)
        with patch("tools.manifest.os.scandir", side_effect=guarded_scandir):
            result = scan_public_manifest(self.root)
        self.assertEqual(result["included"], sorted(ALLOWED))
        excluded = {item["path"] for item in result["excluded"]}
        self.assertIn(".concord/", excluded)
        self.assertNotIn(".concord/session.md", excluded)
        self.assertNotIn(".github/private", seen)
        self.assertNotIn(".github/workflows/sub", seen)

    def test_injected_outside_link_is_rejected_and_not_traversed(self):
        linked = self.root / "src/traceveil/escape"
        linked.mkdir()
        (linked / "hidden.py").write_bytes(b"SYNTHETIC_OUTSIDE_LINK_TARGET")
        calls = []
        def checker(path, root):
            calls.append(path)
            return "link_outside_root" if path == linked else None
        result = scan_public_manifest(self.root, link_checker=checker)
        self.assertIn({"path": "src/traceveil/escape/", "reason": "link_outside_root"}, result["excluded"])
        self.assertNotIn(linked / "hidden.py", calls)
        self.assertNotIn("src/traceveil/escape/hidden.py", result["included"])

    def test_real_symlink_or_explicit_platform_limit(self):
        outside = self.container / "outside.py"
        outside.write_bytes(b"SYNTHETIC_OUTSIDE_ONLY")
        linked = self.root / "src/traceveil/outside.py"
        try:
            linked.symlink_to(outside)
        except OSError as error:
            # The injectable-decision and default-detection tests still execute.
            self.assertIn(getattr(error, "winerror", None), (5, 50, 1314, None))
            print("MANIFEST_PLATFORM_LIMIT: symlink creation unavailable; injected and mocked rejection tested")
            return
        result = scan_public_manifest(self.root)
        self.assertIn({"path": "src/traceveil/outside.py", "reason": "link_outside_root"}, result["excluded"])
        self.assertNotIn("src/traceveil/outside.py", result["included"])
        self.assertEqual(outside.read_bytes(), b"SYNTHETIC_OUTSIDE_ONLY")

    def test_default_link_detection_rejects_outside_inside_and_unresolved_links(self):
        path = self.root / "src/traceveil/core.py"
        with patch("tools.manifest._is_link", return_value=True):
            with patch.object(Path, "resolve", return_value=self.container / "outside.py"):
                self.assertEqual(link_rejection_reason(path, self.root), "link_outside_root")
            with patch.object(Path, "resolve", return_value=self.root / "README.md"):
                self.assertEqual(link_rejection_reason(path, self.root), "link_excluded")
            with patch.object(Path, "resolve", side_effect=OSError("SYNTHETIC_PRIVATE_ERROR")):
                self.assertEqual(link_rejection_reason(path, self.root), "unresolved_link")

    def test_directory_junction_detection_uses_reparse_metadata(self):
        class ReparseStat:
            st_file_attributes = 0x400
        path = self.root / "src/traceveil"
        with patch.object(Path, "is_symlink", return_value=False), patch.object(Path, "lstat", return_value=ReparseStat()):
            with patch.object(Path, "resolve", return_value=self.container / "outside"):
                self.assertEqual(link_rejection_reason(path, self.root), "link_outside_root")

    def test_unreadable_directory_is_reported_as_incomplete(self):
        real_scandir = os.scandir
        def blocked(path):
            if Path(path) == self.root / "tests":
                raise PermissionError("SYNTHETIC_PRIVATE_ERROR")
            return real_scandir(path)
        with patch("tools.manifest.os.scandir", side_effect=blocked):
            result = scan_public_manifest(self.root)
        self.assertFalse(result["complete"])
        self.assertIn({"path": "tests/", "reason": "unreadable_directory"}, result["excluded"])
        self.assertNotIn("SYNTHETIC_PRIVATE_ERROR", json.dumps(result))

    def test_module_command_is_local_read_only_and_deterministic(self):
        before = self.fingerprint()
        environment = dict(os.environ, PYTHONPATH=str(PROJECT), PYTHONDONTWRITEBYTECODE="1")
        command = [sys.executable, "-m", "tools.manifest", str(self.root)]
        result = subprocess.run(command, cwd=self.container, env=environment, capture_output=True,
                                text=True, encoding="utf-8", timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(json.loads(result.stdout), scan_public_manifest(self.root))
        self.assertEqual(self.fingerprint(), before)
        self.assertNotIn("MANIFEST_SYNTHETIC_ONLY", result.stdout)


if __name__ == "__main__":
    unittest.main()
