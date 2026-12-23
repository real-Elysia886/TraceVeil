"""Independent offline candidate guards, legacy inventory, and install checks."""

from __future__ import annotations

import copy
import base64
import csv
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch
import warnings
import zipfile

from tools import package_audit
from tools.package_audit import (
    PackageAuditError,
    _path_or_user_marker_present,
    _standalone_path_leak,
    build_environment,
    build_wheel_candidate,
    inspect_wheel_inventory,
    verify_wheel_candidate,
)


PROJECT = Path(__file__).resolve().parents[1]
SCRIPT = PROJECT / "scripts/build_v21_candidate.py"
LEGACY = (
    PROJECT / "artifacts/releases/traceveil-0.1.0"
    / "traceveil-0.1.0-py3-none-any.whl"
)
SECRET_SENTINELS = (
    "DEMO_ONLY_NOT_A_CREDENTIAL",
    "PRIVATE_PACKAGE_GUARD_SECRET",
    "demo_user",
    "r-17",
    "r-28",
)


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _artifact_paths() -> tuple[str, ...]:
    paths = [PROJECT / "build", PROJECT / "dist"]
    paths.extend(PROJECT.glob("*.egg-info"))
    paths.extend((PROJECT / "src").rglob("*.egg-info"))
    return tuple(sorted(path.relative_to(PROJECT).as_posix() for path in paths if path.exists()))


def _isolated_environment() -> dict[str, str]:
    environment = dict(os.environ)
    for name in ("PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"):
        environment.pop(name, None)
    environment["PIP_NO_INDEX"] = "1"
    environment["PYTHONNOUSERSITE"] = "1"
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["PYTHONIOENCODING"] = "utf-8"
    return environment


class DetachedCandidateScriptTests(unittest.TestCase):
    def test_detached_script_needs_only_its_adjacent_standard_library_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / SCRIPT.name
            shutil.copyfile(SCRIPT, script)
            runtime = root / "runtime"
            runtime.mkdir()
            wheel = root / "traceveil-0.1.0-py3-none-any.whl"
            with zipfile.ZipFile(wheel, "w") as archive:
                archive.writestr("traceveil/__init__.py", "raise RuntimeError('not an import')")
                archive.writestr("traceveil-0.1.0.dist-info/METADATA", "Name: traceveil\nVersion: 0.1.0\n\n")

            def run(action):
                return subprocess.run(
                    [sys.executable, "-I", "-B", str(script), action, "--wheel", str(wheel)],
                    cwd=runtime, env=_isolated_environment(), capture_output=True, text=True, timeout=30,
                )

            unavailable = run("--inspect-inventory")
            self.assertEqual(unavailable.returncode, 2)
            self.assertEqual(json.loads(unavailable.stdout)["error"]["code"], "candidate_guard_unavailable")
            shutil.copyfile(package_audit.__file__, root / "package_audit.py")
            inventory = run("--inspect-inventory")
            self.assertEqual(inventory.returncode, 1, inventory.stderr)
            self.assertIn("legacy_package_missing_v2", json.loads(inventory.stdout)["blocking_reasons"])
            rejected = run("--verify")
            self.assertEqual(rejected.returncode, 2)
            self.assertEqual(json.loads(rejected.stdout)["error"]["code"], "legacy_package_missing_v2")
            self.assertEqual(list(runtime.iterdir()), [])


class V210501PackageGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="traceveil-package-guard-test-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.scratch = Path(cls.temporary.name)
        cls.artifacts_before = _artifact_paths()
        cls.pyproject_before = (PROJECT / "pyproject.toml").read_bytes()
        cls.legacy = cls.scratch / "synthetic-legacy-py3-none-any.whl"
        with zipfile.ZipFile(cls.legacy, "w") as archive:
            archive.writestr("traceveil/__init__.py", "raise RuntimeError('never import inventory')\n")
            archive.writestr("traceveil/cli.py", "raise RuntimeError('never execute inventory')\n")
            archive.writestr(
                "traceveil-0.1.0.dist-info/METADATA",
                "Metadata-Version: 2.4\nName: traceveil\nVersion: 0.1.0\n\n",
            )
            archive.writestr("traceveil-0.1.0.dist-info/WHEEL", "Wheel-Version: 1.0\nTag: py3-none-any\n")
            archive.writestr("traceveil-0.1.0.dist-info/RECORD", "")
        cls.legacy_before = _digest(cls.legacy)
        cls.output = cls.scratch / "built"
        cls.manifest = build_wheel_candidate(PROJECT, cls.output, install_smoke=False)
        cls.manifest_path = cls.output / "candidate_manifest.json"
        cls.wheel = cls.output / cls.manifest["candidate_filename"]

    def _rewrite_wheel(
        self,
        directory: Path,
        *,
        omit: str | None = None,
        extra=None,
        change: str | None = None,
        change_bytes: bytes | None = None,
        recompute_record: bool = False,
    ) -> Path:
        directory.mkdir()
        target = directory / self.wheel.name
        entries = []
        with zipfile.ZipFile(self.wheel) as original, zipfile.ZipFile(target, "w") as altered:
            for item in original.infolist():
                if item.filename == omit:
                    continue
                value = original.read(item)
                if change is not None and item.filename == change:
                    value += change_bytes if change_bytes is not None else b"\n# controlled changed candidate\n"
                entries.append((item, value))
            if extra is not None:
                info, value = extra
                entries.append((info if isinstance(info, zipfile.ZipInfo) else zipfile.ZipInfo(info), value))
            if recompute_record:
                record_index = next(
                    index for index, (item, _) in enumerate(entries)
                    if item.filename.endswith(".dist-info/RECORD")
                )
                record_name = entries[record_index][0].filename
                rows = []
                for item, value in entries:
                    if item.is_dir():
                        continue
                    if item.filename == record_name:
                        rows.append((item.filename, "", ""))
                    else:
                        digest = base64.urlsafe_b64encode(hashlib.sha256(value).digest()).rstrip(b"=").decode("ascii")
                        rows.append((item.filename, "sha256=" + digest, str(len(value))))
                output = io.StringIO(newline="")
                csv.writer(output, lineterminator="\n").writerows(rows)
                item, _ = entries[record_index]
                entries[record_index] = (item, output.getvalue().encode("utf-8"))
            for item, value in entries:
                altered.writestr(item, value)
        return target

    def _assert_rejected(self, wheel: Path, code: str, *, manifest_path=None):
        with self.assertRaises(PackageAuditError) as raised:
            verify_wheel_candidate(wheel, manifest_path=manifest_path)
        self.assertEqual(raised.exception.code, code)
        self.assertNotIn(str(wheel), str(raised.exception))
        self.assertNotIn("PRIVATE_PACKAGE_GUARD_SECRET", str(raised.exception))

    def test_real_legacy_inventory_is_read_only_and_ineligible(self):
        if not LEGACY.is_file():
            self.assertFalse(LEGACY.exists())
            print("HISTORICAL_WHEEL_UNVERIFIED: missing local artifact, no history file was opened")
            return
        before = _digest(LEGACY)
        inventory = inspect_wheel_inventory(LEGACY)
        self.assertFalse(inventory["has_v2"])
        self.assertFalse(inventory["eligible_candidate"])
        self.assertIn("legacy_package_missing_v2", inventory["blocking_reasons"])
        self.assertEqual(inventory["candidate_sha256"], before)
        self._assert_rejected(LEGACY, "legacy_package_missing_v2")
        self.assertEqual(_digest(LEGACY), before)

    def test_synthetic_legacy_is_rejected_without_importing_it(self):
        inventory = inspect_wheel_inventory(self.legacy)
        self.assertFalse(inventory["has_v2"])
        self.assertFalse(inventory["eligible_candidate"])
        self.assertIn("legacy_package_missing_v2", inventory["blocking_reasons"])
        self._assert_rejected(self.legacy, "legacy_package_missing_v2")
        self.assertEqual(_digest(self.legacy), self.legacy_before)

    def test_real_build_manifest_is_complete_and_package_version_is_unchanged(self):
        manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest, self.manifest)
        self.assertEqual(manifest["format"], "traceveil-candidate-manifest-v1")
        self.assertEqual(manifest["version"], 1)
        self.assertEqual(manifest["package"], {"name": "traceveil", "version": "0.1.0"})
        self.assertEqual(manifest["development_stage"], "v2.1-dev")
        self.assertEqual(manifest["candidate_sha256"], _digest(self.wheel))
        self.assertRegex(manifest["source_manifest_sha256"], r"^[0-9a-f]{64}$")
        self.assertTrue(manifest["source_files"])
        self.assertEqual(manifest["runtime_dependencies"], [])
        self.assertIn("traceveil/v2/service.py", manifest["wheel_members"])
        self.assertIn("traceveil/v2/data/case504/gateway.jsonl", manifest["wheel_members"])
        self.assertTrue(manifest["wheel_member_hashes"])
        self.assertTrue({"python", "setuptools", "builder", "platform"} <= set(manifest["build_tools"]))
        for row in manifest["source_files"]:
            self.assertFalse(Path(row["path"]).is_absolute())
            self.assertNotIn("..", Path(row["path"]).parts)
            self.assertEqual(row["sha256"], _digest(PROJECT / row["path"]))
        public = json.dumps(manifest, ensure_ascii=False)
        self.assertNotIn(str(PROJECT), public)
        self.assertNotIn(str(Path.home()), public)
        self.assertEqual((PROJECT / "pyproject.toml").read_bytes(), self.pyproject_before)
        self.assertEqual(tomllib.loads(self.pyproject_before.decode())["project"]["version"], "0.1.0")
        self.assertEqual(_artifact_paths(), self.artifacts_before)

    def test_verifier_runs_detached_without_source_tree_or_pythonpath(self):
        with tempfile.TemporaryDirectory(dir=self.scratch) as temporary:
            root = Path(temporary)
            detached_guard = root / "guard.py"
            shutil.copyfile(Path(package_audit.__file__), detached_guard)
            cwd = root / "empty-runtime"
            cwd.mkdir()
            code = (
                "import importlib.util,json,sys; "
                "s=importlib.util.spec_from_file_location('detached_guard',sys.argv[1]); "
                "m=importlib.util.module_from_spec(s); sys.modules[s.name]=m; "
                "s.loader.exec_module(m); "
                "print(json.dumps(m.verify_wheel_candidate(sys.argv[2],manifest_path=sys.argv[3])))"
            )
            process = subprocess.run(
                [sys.executable, "-I", "-c", code, str(detached_guard), str(self.wheel), str(self.manifest_path)],
                cwd=cwd, env=_isolated_environment(), capture_output=True, text=True,
                encoding="utf-8", timeout=120, check=False,
            )
            self.assertEqual(process.returncode, 0, process.stderr)
            result = json.loads(process.stdout)
            self.assertEqual(result["status"], "pass")
            self.assertEqual(result["candidate_sha256"], _digest(self.wheel))
            self.assertNotIn(str(PROJECT), process.stdout)

            script = root / SCRIPT.name
            shutil.copyfile(SCRIPT, script)
            detached_guard.rename(root / "package_audit.py")
            command = subprocess.run(
                [sys.executable, "-I", "-B", str(script), "--verify", "--wheel", str(self.wheel),
                 "--manifest", str(self.manifest_path)],
                cwd=cwd, env=_isolated_environment(), capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(command.returncode, 0, command.stderr)
            self.assertEqual(json.loads(command.stdout), result)

    def test_install_smoke_runs_four_commands_from_fresh_venv(self):
        result = verify_wheel_candidate(self.wheel, manifest_path=self.manifest_path, install_smoke=True)
        self.assertEqual(result["status"], "pass")
        self.assertTrue(result["installed_from_isolated_environment"])
        self.assertTrue({"--version", "demo", "scan", "prepare", "audit"} <= set(result["successful_smoke_steps"]))
        self.assertIn("headless-tkinter-blocked", result["successful_smoke_steps"])
        self.assertIn("console-script", result["successful_smoke_steps"])
        self.assertFalse({"PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"} & set(build_environment(isolated=True)))
        public = json.dumps(result, ensure_ascii=False)
        self.assertNotIn(str(PROJECT), public)
        self.assertNotIn(str(Path.home()), public)
        for sensitive in SECRET_SENTINELS:
            self.assertNotIn(sensitive, public)
        self.assertEqual(_artifact_paths(), self.artifacts_before)

    def test_checkout_audit_compares_source_even_when_archive_record_is_consistent(self):
        with tempfile.TemporaryDirectory(dir=self.scratch) as temporary:
            changed = self._rewrite_wheel(
                Path(temporary) / "changed", change="traceveil/v2/service.py", recompute_record=True,
            )
            with self.assertRaises(PackageAuditError) as raised:
                package_audit.audit_wheel_archive(changed, source_root=PROJECT)
            self.assertEqual(raised.exception.code, "forbidden_archive_member")

    def test_same_filename_changed_wheel_is_rejected_by_original_manifest(self):
        with tempfile.TemporaryDirectory(dir=self.scratch) as temporary:
            changed = self._rewrite_wheel(Path(temporary) / "same-name", change="traceveil/v2/service.py")
            self.assertEqual(changed.name, self.wheel.name)
            self.assertNotEqual(_digest(changed), self.manifest["candidate_sha256"])
            self._assert_rejected(changed, "candidate_sha256_mismatch", manifest_path=self.manifest_path)

    def test_required_data_is_checked_without_manifest_and_after_manifest_rehash(self):
        missing = "traceveil/v2/data/case504/gateway.jsonl"
        with tempfile.TemporaryDirectory(dir=self.scratch) as temporary:
            root = Path(temporary)
            changed = self._rewrite_wheel(root / "missing-data", omit=missing)
            self._assert_rejected(changed, "candidate_data_missing")
            manifest = copy.deepcopy(self.manifest)
            manifest["candidate_sha256"] = _digest(changed)
            manifest["wheel_members"] = [name for name in manifest["wheel_members"] if name != missing]
            manifest["wheel_member_hashes"] = [row for row in manifest["wheel_member_hashes"] if row["path"] != missing]
            manifest_path = root / "rehashed.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            self._assert_rejected(changed, "candidate_data_missing", manifest_path=manifest_path)

    def test_all_core_modules_and_share_assets_are_required_without_manifest(self):
        missing_members = (
            ("traceveil/v2/verify_privacy.py", "candidate_member_missing"),
            ("traceveil-0.1.0.dist-info/licenses/LICENSE", "invalid_candidate_archive"),
            ("traceveil-0.1.0.dist-info/entry_points.txt", "invalid_candidate_archive"),
            (
                "traceveil-0.1.0.data/data/share/traceveil/schemas/suricata.json",
                "candidate_data_missing",
            ),
        )
        with tempfile.TemporaryDirectory(dir=self.scratch) as temporary:
            for index, (member, code) in enumerate(missing_members):
                with self.subTest(member=member):
                    changed = self._rewrite_wheel(
                        Path(temporary) / str(index), omit=member, recompute_record=True,
                    )
                    self._assert_rejected(changed, code)

    def test_installed_console_entry_point_must_match_project_script(self):
        with tempfile.TemporaryDirectory(dir=self.scratch) as temporary:
            changed = self._rewrite_wheel(
                Path(temporary) / "changed-entry-point",
                change="traceveil-0.1.0.dist-info/entry_points.txt",
                change_bytes=b"\ntraceveil = traceveil.cli:missing\n",
                recompute_record=True,
            )
            self._assert_rejected(changed, "invalid_candidate_entry_point")

    def test_collaboration_logs_and_frozen_data_are_forbidden(self):
        members = (
            ".orca/private.json", ".concord/private.json", "AGENTS.md",
            "traceveil/v2/data/release_frozen/case.jsonl", "traceveil/v2/data/real.log",
            "traceveil/v2/data/frozen_truth.json", "traceveil/v2/data/unapproved.json",
        )
        with tempfile.TemporaryDirectory(dir=self.scratch) as temporary:
            root = Path(temporary)
            for index, name in enumerate(members):
                with self.subTest(member=name):
                    changed = self._rewrite_wheel(root / str(index), extra=(name, b"PRIVATE_PACKAGE_GUARD_SECRET"))
                    self._assert_rejected(changed, "forbidden_archive_member")

    def test_duplicate_traversal_and_symbolic_archive_members_are_rejected(self):
        with tempfile.TemporaryDirectory(dir=self.scratch) as temporary:
            root = Path(temporary)
            link = zipfile.ZipInfo("traceveil/v2/data/link.py")
            link.create_system = 3
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            entries = (
                ("../outside.py", b"do not extract"),
                ("traceveil/v2/service.py", b"duplicate"),
                (link, b"../../outside.py"),
            )
            for index, entry in enumerate(entries):
                with self.subTest(index=index), warnings.catch_warnings():
                    warnings.simplefilter("ignore", UserWarning)
                    changed = self._rewrite_wheel(root / str(index), extra=entry)
                    self._assert_rejected(changed, "forbidden_archive_member")

    def test_wheel_filename_tags_must_match_wheel_metadata_tags(self):
        with tempfile.TemporaryDirectory(dir=self.scratch) as temporary:
            root = Path(temporary)
            changed = root / self.wheel.name
            with zipfile.ZipFile(self.wheel) as original, zipfile.ZipFile(changed, "w") as altered:
                for item in original.infolist():
                    value = original.read(item)
                    if item.filename.endswith(".dist-info/WHEEL"):
                        value = value.replace(b"Tag: py3-none-any", b"Tag: py2-none-any")
                    altered.writestr(item, value)
            self._assert_rejected(changed, "invalid_candidate_metadata")

    def test_utf8_headers_produce_fixed_errors_and_text_inventory(self):
        with tempfile.TemporaryDirectory(dir=self.scratch) as temporary:
            path = Path(temporary) / self.wheel.name
            for field, value, code in (
                ("Name", "本地包", "invalid_candidate_metadata"),
                ("Version", "一", "invalid_candidate_metadata"),
                ("Tag", "py3-none-任意", "invalid_candidate_metadata"),
                ("Requires-Dist", "合成甲\nRequires-Dist: 合成乙", "unexpected_runtime_dependency"),
            ):
                with self.subTest(field=field):
                    with zipfile.ZipFile(self.wheel) as original, zipfile.ZipFile(path, "w") as changed:
                        for member in original.infolist():
                            raw = original.read(member)
                            if member.filename.endswith(".dist-info/METADATA"):
                                raw = (
                                    f"Name: {value if field == 'Name' else 'traceveil'}\n"
                                    f"Version: {value if field == 'Version' else '0.1.0'}\n"
                                ).encode()
                                if field == "Requires-Dist":
                                    raw += f"Requires-Dist: {value}\n".encode()
                            if member.filename.endswith(".dist-info/WHEEL") and field == "Tag":
                                raw = raw.replace(b"Tag: py3-none-any", f"Tag: {value}".encode())
                            changed.writestr(member, raw)
                    self._assert_rejected(path, code)
                    if field == "Requires-Dist":
                        inventory = inspect_wheel_inventory(path)
                        self.assertCountEqual(inventory["runtime_dependencies"], ["合成甲", "合成乙"])

    def test_foreign_user_path_detection_allows_only_known_synthetic_names(self):
        paths = (
            b"source=/home/alice/private.jsonl",
            b"source=/Users/bob/secret.jsonl",
            b"source=C:\\Users\\alice\\private.jsonl",
            b"source=C:/Users/alice/private.jsonl",
        )
        for raw in paths:
            with self.subTest(path=raw):
                self.assertTrue(_standalone_path_leak(raw))
                self.assertTrue(_path_or_user_marker_present(raw, PROJECT))
        self.assertTrue(_standalone_path_leak(b"source=/home/_alice/private.jsonl"))
        self.assertTrue(_standalone_path_leak(b"source=C:\\Users\\_alice\\private.jsonl"))
        self.assertFalse(_standalone_path_leak(b"source=/home/demo_user/app.jsonl"))
        self.assertFalse(_standalone_path_leak(b"source=/home/clean_u/pkg/mod_1.py"))

    def test_path_leak_in_member_is_rejected_after_valid_record_recalculation(self):
        with tempfile.TemporaryDirectory(dir=self.scratch) as temporary:
            changed = self._rewrite_wheel(
                Path(temporary) / "user-path",
                change="traceveil/v2/service.py",
                change_bytes=b"\n# leak /home/alice/private.jsonl\n",
                recompute_record=True,
            )
            self._assert_rejected(changed, "user_path_in_candidate")

    def test_missing_build_dependencies_fail_closed_without_using_legacy_wheel(self):
        original = importlib.util.find_spec
        for unavailable in ({"setuptools"}, {"build", "pip"}, {"setuptools", "build", "pip"}):
            with self.subTest(unavailable=sorted(unavailable)):
                def find_spec(name, *args, **kwargs):
                    return None if name in unavailable else original(name, *args, **kwargs)
                with patch("tools.package_audit.importlib.util.find_spec", side_effect=find_spec):
                    with self.assertRaises(PackageAuditError) as raised:
                        package_audit._detect_build_tools()
                self.assertEqual(raised.exception.code, "missing_build_dependency")
        self.assertEqual(_digest(self.legacy), self.legacy_before)

    def test_existing_candidate_and_manifest_are_never_overwritten(self):
        before = {path.name: path.read_bytes() for path in self.output.iterdir() if path.is_file()}
        with self.assertRaises(PackageAuditError):
            build_wheel_candidate(PROJECT, self.output, install_smoke=False)
        self.assertEqual({path.name: path.read_bytes() for path in self.output.iterdir() if path.is_file()}, before)
        self.assertEqual(_artifact_paths(), self.artifacts_before)

    def test_manifest_strict_json_rejects_duplicate_keys_and_nonfinite_numbers(self):
        with tempfile.TemporaryDirectory(dir=self.scratch) as temporary:
            for index, raw in enumerate((
                '{"format":"traceveil-candidate-manifest-v1","format":"changed"}',
                '{"format":"traceveil-candidate-manifest-v1","version":NaN}',
                '[' * 2000 + ']' * 2000,
            )):
                with self.subTest(index=index):
                    manifest_path = Path(temporary) / f"bad-{index}.json"
                    manifest_path.write_text(raw, encoding="utf-8")
                    with self.assertRaises(PackageAuditError):
                        verify_wheel_candidate(self.wheel, manifest_path=manifest_path)

    def test_manifest_wrong_field_types_and_invalid_unicode_use_fixed_error_codes(self):
        with tempfile.TemporaryDirectory(dir=self.scratch) as temporary:
            path = Path(temporary) / "manifest.json"
            for key, value in (
                ("build_tools.builder.name", []),
                ("build_tools.builder.name", {}),
                ("build_tools.builder.version", 1),
                ("build_tools.platform.system", []),
                ("successful_smoke_steps", ["\ud800"]),
            ):
                with self.subTest(key=key, value=value):
                    manifest = copy.deepcopy(self.manifest)
                    target = manifest
                    *parts, name = key.split(".")
                    for part in parts:
                        target = target[part]
                    target[name] = value
                    path.write_text(json.dumps(manifest), encoding="utf-8")
                    self._assert_rejected(self.wheel, "invalid_candidate_manifest", manifest_path=path)

    def test_manifest_metadata_and_member_hashes_are_checked_independently(self):
        altered = []
        wrong_name = copy.deepcopy(self.manifest)
        wrong_name["package"]["name"] = "substituted"
        altered.append(wrong_name)
        wrong_version = copy.deepcopy(self.manifest)
        wrong_version["package"]["version"] = "0.9.9"
        altered.append(wrong_version)
        missing_member = copy.deepcopy(self.manifest)
        missing_member["wheel_members"] = missing_member["wheel_members"][:-1]
        altered.append(missing_member)
        wrong_hash = copy.deepcopy(self.manifest)
        wrong_hash["wheel_member_hashes"][0]["sha256"] = "0" * 64
        altered.append(wrong_hash)
        missing_field = copy.deepcopy(self.manifest)
        del missing_field["source_manifest_sha256"]
        altered.append(missing_field)
        with tempfile.TemporaryDirectory(dir=self.scratch) as temporary:
            for index, manifest in enumerate(altered):
                with self.subTest(index=index):
                    manifest_path = Path(temporary) / f"altered-{index}.json"
                    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
                    with self.assertRaises(PackageAuditError):
                        verify_wheel_candidate(self.wheel, manifest_path=manifest_path)

    def test_manifest_rejects_unknown_and_inconsistent_optional_claims(self):
        variants = []
        differences = copy.deepcopy(self.manifest)
        differences["logical_rebuild_differences"] = ["traceveil/v2/service.py"]
        variants.append(differences)
        forged = copy.deepcopy(self.manifest)
        forged["forged_claim"] = "official_release_passed"
        variants.append(forged)
        incomplete_smoke = copy.deepcopy(self.manifest)
        incomplete_smoke["installed_from_isolated_environment"] = True
        incomplete_smoke["successful_smoke_steps"] = []
        variants.append(incomplete_smoke)
        with tempfile.TemporaryDirectory(dir=self.scratch) as temporary:
            for index, manifest in enumerate(variants):
                with self.subTest(index=index):
                    manifest_path = Path(temporary) / f"invalid-optional-{index}.json"
                    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
                    with self.assertRaises(PackageAuditError) as raised:
                        verify_wheel_candidate(self.wheel, manifest_path=manifest_path)
                    self.assertEqual(raised.exception.code, "invalid_candidate_manifest")

    def test_cli_build_verify_and_legacy_inventory_from_empty_working_directory(self):
        with tempfile.TemporaryDirectory(dir=self.scratch) as temporary:
            root = Path(temporary)
            cwd = root / "empty"
            cwd.mkdir()
            output = root / "cli-build"
            def run(*arguments):
                return subprocess.run(
                    [sys.executable, str(SCRIPT), *arguments], cwd=cwd,
                    env=_isolated_environment(), capture_output=True, text=True,
                    encoding="utf-8", timeout=240, check=False,
                )
            built = run("--build", "--out-dir", str(output), "--no-smoke")
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            manifest_path = output / "candidate_manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            wheel = output / manifest["candidate_filename"]
            verified = run("--verify", "--wheel", str(wheel), "--manifest", str(manifest_path), "--install-smoke")
            self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
            verification = json.loads(verified.stdout)
            self.assertEqual(verification["status"], "pass")
            self.assertTrue(verification["installed_from_isolated_environment"])
            self.assertTrue({"demo", "scan", "prepare", "audit"} <= set(verification["successful_smoke_steps"]))
            inventoried = run("--inspect-inventory", "--wheel", str(self.legacy))
            inventory = json.loads(inventoried.stdout)
            self.assertFalse(inventory["eligible_candidate"])
            self.assertIn("legacy_package_missing_v2", inventory["blocking_reasons"])
            self.assertEqual(_digest(self.legacy), self.legacy_before)
            self.assertEqual(_artifact_paths(), self.artifacts_before)


if __name__ == "__main__":
    unittest.main()
