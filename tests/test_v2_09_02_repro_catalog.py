"""Tests for V2-09-02: local reproduction catalog, security guards, and offline re-execution."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from traceveil.v2.repro_catalog import (
    CatalogError,
    EvidenceArtifact,
    build_reproduction_catalog,
    render_catalog_markdown,
)

PROJECT = Path(__file__).resolve().parents[1]


class V20902ReproCatalogTests(unittest.TestCase):
    def test_v2_09_02_empty_partial_and_complete_synthetic_catalogs_and_offline_rerun(self):
        # 1. Empty evidence -> lists all missing slots & never claims registration/awards!
        empty = build_reproduction_catalog(PROJECT, candidate_version="0.1.0", artifacts=())
        self.assertEqual(empty["registration_status"], "pending_owner")
        self.assertEqual(empty["award_claim"], "none")
        self.assertIn("missing_optional_evidence:V2-04-10_desktop_bundle", empty["pending_verification"])
        self.assertIn("missing_optional_evidence:V2-08-02_package_audit", empty["pending_verification"])
        self.assertIn("missing_technical_reproduction", empty["pending_verification"])

        # 2. Partial evidence (only 1 technical item + 07-04 slot) -> still flags remaining 3 missing slots!
        demo_artifact = EvidenceArtifact(
            item_id="repro_demo_504",
            section="technical_reproduction",
            version="0.1.0",
            command="demo --json",
            artifact_relpath="src/traceveil/v2/demo.py",
            slot="V2-07-04_perf_fix",
            synthetic=True,
        )
        partial = build_reproduction_catalog(PROJECT, candidate_version="0.1.0", artifacts=(demo_artifact,))
        self.assertNotIn("missing_optional_evidence:V2-07-04_perf_fix", partial["pending_verification"])
        self.assertIn("missing_optional_evidence:V2-04-10_desktop_bundle", partial["pending_verification"])

        # 3. Complete synthetic evidence covering all 4 optional slots + markdown rendering!
        complete_artifacts = (
            demo_artifact,
            EvidenceArtifact(
                item_id="synth_dev_bench",
                section="synthetic_statistics",
                version="0.1.0",
                command="bench --suite dev",
                artifact_relpath="src/traceveil/v2/bench_runner.py",
                slot="V2-06-08_third_party_tool",
                synthetic=True,
            ),
            EvidenceArtifact(
                item_id="repro_desktop_check",
                section="technical_reproduction",
                version="0.1.0",
                command="demo --json",
                artifact_relpath="src/traceveil/v2/desktop_app.py",
                slot="V2-04-10_desktop_bundle",
                synthetic=True,
            ),
            EvidenceArtifact(
                item_id="repro_pkg_check",
                section="technical_reproduction",
                version="0.1.0",
                command="demo --json",
                artifact_relpath="pyproject.toml",
                slot="V2-08-02_package_audit",
                synthetic=True,
            ),
        )
        full = build_reproduction_catalog(PROJECT, candidate_version="0.1.0", artifacts=complete_artifacts)
        self.assertFalse(any(g.startswith("missing_optional_evidence:") for g in full["pending_verification"]))
        md = render_catalog_markdown(full)
        self.assertIn("repro_demo_504", md)
        self.assertIn("synth_dev_bench", md)

        # Offline re-execution of one traceable entry drawn directly from the catalog!
        picked = full["technical_reproduction"][0]
        env = dict(os.environ, PYTHONPATH=str(PROJECT / "src"), PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run(
            [sys.executable, "-m", "traceveil", *picked["command"].split()],
            cwd=PROJECT,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["status"], "PASS")

    def test_v2_09_02_rejects_broken_link_duplicate_unauthorized_private_note_traversal_and_synthetic_smuggling(self):
        # 1. Broken artifact link -> rejected!
        with self.assertRaises(CatalogError) as c1:
            build_reproduction_catalog(
                PROJECT,
                candidate_version="0.1.0",
                artifacts=(
                    EvidenceArtifact("e1", "technical_reproduction", "0.1.0", "demo", artifact_relpath="does/not/exist.py"),
                ),
            )
        self.assertEqual(c1.exception.code, "broken_artifact_link")

        # 2. Duplicate item_id -> rejected!
        a = EvidenceArtifact("dup", "technical_reproduction", "0.1.0", "demo")
        with self.assertRaises(CatalogError) as c2:
            build_reproduction_catalog(PROJECT, candidate_version="0.1.0", artifacts=(a, a))
        self.assertEqual(c2.exception.code, "duplicate_evidence_item")

        # 3. Unauthorized attachment -> rejected!
        with self.assertRaises(CatalogError) as c3:
            build_reproduction_catalog(
                PROJECT,
                candidate_version="0.1.0",
                artifacts=(
                    EvidenceArtifact("u1", "authorized_cases", "0.1.0", "demo", synthetic=False, authorized=False),
                ),
            )
        self.assertEqual(c3.exception.code, "unauthorized_attachment")

        # 4. Private note or .concord path -> rejected!
        with self.assertRaises(CatalogError) as c4:
            build_reproduction_catalog(
                PROJECT,
                candidate_version="0.1.0",
                artifacts=(
                    EvidenceArtifact("p1", "technical_reproduction", "0.1.0", "demo", private_note=True),
                ),
            )
        self.assertEqual(c4.exception.code, "private_note_forbidden")

        with self.assertRaises(CatalogError) as c5:
            build_reproduction_catalog(
                PROJECT,
                candidate_version="0.1.0",
                artifacts=(
                    EvidenceArtifact("p2", "technical_reproduction", "0.1.0", "demo", artifact_relpath=".concord/ANTIGRAVITY_BRIEF.md"),
                ),
            )
        self.assertEqual(c5.exception.code, "private_note_forbidden")

        # 5. Directory traversal -> rejected!
        with self.assertRaises(CatalogError) as c6:
            build_reproduction_catalog(
                PROJECT,
                candidate_version="0.1.0",
                artifacts=(
                    EvidenceArtifact("t1", "technical_reproduction", "0.1.0", "demo", artifact_relpath="../outside.txt"),
                ),
            )
        self.assertEqual(c6.exception.code, "path_traversal_forbidden")

        # 6. Synthetic item smuggled into authorized_cases -> rejected!
        with self.assertRaises(CatalogError) as c7:
            build_reproduction_catalog(
                PROJECT,
                candidate_version="0.1.0",
                artifacts=(
                    EvidenceArtifact("s1", "authorized_cases", "0.1.0", "demo", synthetic=True, authorized=True),
                ),
            )
        self.assertEqual(c7.exception.code, "synthetic_mixed_into_real_scores")


if __name__ == "__main__":
    unittest.main()
