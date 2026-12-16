"""Install-candidate inventory, reproducibility, and smoke tests for V2-08-02."""

from pathlib import Path
import tempfile
import unittest
import zipfile

from traceveil.v2.package_audit import (
    PackageAuditError,
    audit_wheel_archive,
    run_package_audit,
)


PROJECT = Path(__file__).resolve().parents[1]
FORBIDDEN_CONTENT = b"PRIVATE_USER_PATH_SHOULD_NEVER_ENTER_PACKAGE"


class PackageAuditTests(unittest.TestCase):
    def test_artificial_archive_with_disabled_member_fails_closed_without_path_echo(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "tampered-candidate.whl"
            with zipfile.ZipFile(archive, "w") as wheel:
                wheel.writestr("traceveil/__init__.py", b"__version__ = '0.1.0'\n")
                wheel.writestr(".concord/private-session.txt", FORBIDDEN_CONTENT)

            with self.assertRaises(PackageAuditError) as raised:
                audit_wheel_archive(archive, source_root=PROJECT)

            self.assertEqual(raised.exception.code, "forbidden_archive_member")
            self.assertNotIn(str(archive), str(raised.exception))
            self.assertNotIn(FORBIDDEN_CONTENT.decode(), str(raised.exception))
            self.assertIsNone(raised.exception.__context__)

    def test_clean_build_rebuild_install_inventory_hash_and_smoke_evidence(self):
        result = run_package_audit(PROJECT)

        self.assertEqual(result.status, "pass")
        self.assertEqual(result.package_name, "traceveil")
        self.assertEqual(result.version, "0.1.0")
        self.assertRegex(result.candidate_sha256, r"^[0-9a-f]{64}$")
        self.assertRegex(result.source_manifest_sha256, r"^[0-9a-f]{64}$")
        self.assertEqual(result.rebuild_logical_differences, ())
        self.assertTrue(result.installed_from_isolated_environment)
        self.assertTrue(result.source_tree_build_artifacts_unchanged)
        self.assertEqual(result.runtime_dependencies, ())
        self.assertIn("traceveil/v2/data/case504/ground_truth.json", result.wheel_members)
        self.assertTrue(result.existing_output_preserved)
        self.assertEqual(
            result.successful_smoke_steps,
            (
                "--version",
                "demo",
                "prepare",
                "audit",
                "unknown-candidate-review",
                "missing-source-error",
                "existing-output-preserved",
            ),
        )
        public = result.to_public_dict()
        self.assertNotIn(str(PROJECT), repr(public))
        self.assertNotIn(FORBIDDEN_CONTENT.decode(), repr(public))


if __name__ == "__main__":
    unittest.main()
