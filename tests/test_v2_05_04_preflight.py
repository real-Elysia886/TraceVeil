"""Tests for V2-05-04: read-only local pre-submission preflight checklist."""

from __future__ import annotations

from pathlib import Path
import shutil
import tempfile
import unittest

from tools.manifest import PUBLIC_FILES
from tools.preflight_check import (
    REQUIRED_LOCAL_ENTRYPOINTS,
    run_preflight_check,
)

PROJECT = Path(__file__).resolve().parents[1]


def _make_clean_mini_copy(dst: Path) -> None:
    for rel in REQUIRED_LOCAL_ENTRYPOINTS:
        src = PROJECT / rel
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
    # Copy public docs in docs/v2 (excluding private launcher notes) so relative links resolve cleanly.
    for md in (PROJECT / "docs/v2").glob("*.md"):
        if md.name == "launcher.zh-CN.md":
            continue
        t = dst / "docs/v2" / md.name
        t.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(md, t)
    for extra in (
        "AGENTS.md",
        "LICENSE",
        "ROADMAP.md",
        *(path for path in PUBLIC_FILES if path.startswith("docs/v2/") and path.endswith(".json")),
    ):
        if (PROJECT / extra).exists():
            t = dst / extra
            t.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(PROJECT / extra, t)
    # Development handoffs link to tests, evidence and trial forms. Use real
    # targets when present. The smaller trial source omits the handoff tree.
    for folder in ("examples", "schemas", "scripts", "tools", "tests", "src/traceveil/v2", "handoff/v2.3"):
        if (PROJECT / folder).is_dir():
            shutil.copytree(
                PROJECT / folder,
                dst / folder,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
                dirs_exist_ok=True,
            )
    # Create an isolated dummy .git/config to prove run_preflight_check NEVER modifies git config!
    git_dir = dst / ".git"
    git_dir.mkdir(exist_ok=True)
    (git_dir / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")


class V20504PreflightTests(unittest.TestCase):
    def test_roadmap_and_handoff_test_links_are_checked_even_in_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_clean_mini_copy(root)
            handoff = root / "docs/v2/fixture-handoff.md"
            handoff.write_text(
                "[Regression](../../tests/test_v2_05_04_preflight.py)\n"
                "[Evidence](../../handoff/v2.3/fixture.json)\n", encoding="utf-8"
            )
            evidence = root / "handoff/v2.3/fixture.json"
            evidence.parent.mkdir(parents=True, exist_ok=True)
            evidence.write_text("{}", encoding="utf-8")
            roadmap = root / "ROADMAP.md"
            roadmap.write_text("[Handoff](docs/v2/fixture-handoff.md)", encoding="utf-8")

            def status():
                items = run_preflight_check(root, check_date="2026-12-16")["items"]
                return next(item["status"] for item in items if item["check_id"] == "markdown_links")

            self.assertEqual(status(), "pass")
            evidence.unlink()
            self.assertEqual(status(), "fail")
            evidence.write_text("{}", encoding="utf-8")
            regression = root / "tests/test_v2_05_04_preflight.py"
            regression.unlink()
            self.assertEqual(status(), "fail")
            shutil.copy2(PROJECT / "tests/test_v2_05_04_preflight.py", regression)
            self.assertEqual(status(), "pass")
            handoff.unlink()
            self.assertEqual(status(), "fail")

    def test_v2_05_04_missing_readme_stale_version_broken_link_no_head_and_missing_receipts_never_mutate_git(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_clean_mini_copy(root)
            git_cfg = root / ".git/config"
            cfg_before = git_cfg.read_bytes()

            # 1. Baseline clean mini copy: no HEAD / no remote / missing receipts -> pending_confirmation!
            base = run_preflight_check(root, check_date="2026-12-16")
            by_id = {it["check_id"]: it for it in base["items"]}
            self.assertEqual(by_id["readme"]["status"], "pass")
            self.assertEqual(by_id["version_consistency"]["status"], "pass")
            self.assertEqual(by_id["distribution_boundary"]["status"], "pass")
            self.assertEqual(by_id["markdown_links"]["status"], "pass")
            self.assertEqual(by_id["git_head"]["status"], "pending_confirmation")
            self.assertEqual(by_id["git_remote"]["status"], "pending_confirmation")
            self.assertEqual(by_id["human_receipts"]["status"], "pending_confirmation")
            self.assertEqual(base["overall_status"], "pending_confirmation")
            self.assertEqual(git_cfg.read_bytes(), cfg_before)

            # 2. Missing README -> fail with fix hint!
            readme_bak = (root / "README.md").read_bytes()
            (root / "README.md").unlink()
            res_no_readme = run_preflight_check(root, check_date="2026-12-16")
            rm_item = {it["check_id"]: it for it in res_no_readme["items"]}["readme"]
            self.assertEqual(rm_item["status"], "fail")
            self.assertEqual(rm_item["code"], "missing_readme")
            self.assertTrue(rm_item["fix_hint"])
            (root / "README.md").write_bytes(readme_bak)

            # 3. Stale/mismatched version in __init__.py -> fail!
            init_path = root / "src/traceveil/__init__.py"
            init_bak = init_path.read_text(encoding="utf-8")
            init_path.write_text(init_bak.replace("0.1.0", "0.0.9"), encoding="utf-8")
            res_ver = run_preflight_check(root, check_date="2026-12-16")
            ver_item = {it["check_id"]: it for it in res_ver["items"]}["version_consistency"]
            self.assertEqual(ver_item["status"], "fail")
            self.assertEqual(ver_item["code"], "version_mismatch_or_stale")
            init_path.write_text(init_bak, encoding="utf-8")

            # 4. Broken relative Markdown link -> fail!
            doc_path = root / "docs/v2/quickstart.en.md"
            doc_bak = doc_path.read_text(encoding="utf-8")
            doc_path.write_text(doc_bak + "\nSee [broken](./nonexistent-guide.md).\n", encoding="utf-8")
            res_link = run_preflight_check(root, check_date="2026-12-16")
            link_item = {it["check_id"]: it for it in res_link["items"]}["markdown_links"]
            self.assertEqual(link_item["status"], "fail")
            self.assertEqual(link_item["code"], "broken_markdown_links")
            self.assertGreater(res_link["broken_link_count"], 0)
            doc_path.write_text(doc_bak, encoding="utf-8")

            # 5. Supplying owner receipts moves human_receipts to pass; git config stays byte-identical!
            res_rcpt = run_preflight_check(
                root,
                human_receipts={
                    "registration_receipt": "OWNER_RECEIPT_2026",
                    "public_repo_url": "https://example.invalid/owner/traceveil",
                },
                check_date="2026-12-16",
            )
            self.assertEqual(
                {it["check_id"]: it for it in res_rcpt["items"]}["human_receipts"]["status"],
                "pass",
            )
            self.assertEqual(git_cfg.read_bytes(), cfg_before)

    def test_v2_05_04_real_repo_preflight_passes_local_checks_and_preserves_git_config(self):
        git_cfg = PROJECT / ".git/config"
        cfg_before = git_cfg.read_bytes() if git_cfg.exists() else None
        res = run_preflight_check(PROJECT, check_date="2026-12-16")
        by_id = {it["check_id"]: it for it in res["items"]}
        self.assertEqual(by_id["readme"]["status"], "pass")
        self.assertEqual(by_id["local_entrypoints"]["status"], "pass")
        self.assertEqual(by_id["markdown_links"]["status"], "pass")
        self.assertEqual(by_id["version_consistency"]["status"], "pass")
        self.assertEqual(by_id["distribution_boundary"]["status"], "pass")
        self.assertEqual(by_id["human_receipts"]["status"], "pending_confirmation")
        if cfg_before is not None:
            self.assertEqual(git_cfg.read_bytes(), cfg_before)


if __name__ == "__main__":
    unittest.main()
