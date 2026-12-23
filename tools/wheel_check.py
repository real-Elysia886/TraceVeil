"""Offline wheel build and isolated-install verification (V2-04-07).

The check builds from a clean temporary copy, installs only the resulting wheel
into a fresh venv with package indexes disabled, and exercises the installed
CLI from a directory outside the source tree. Public results contain fixed
codes and relative package-data names only.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .package_audit import PackageAuditError, run_package_audit


_REPORT_FORMAT = "traceveil-wheel-check-v1"


class WheelCheckError(RuntimeError):
    """Fixed-code failure that never carries subprocess output or a path."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class WheelCheckReport:
    """Safe summary of a clean wheel build and installed CLI smoke test."""

    status: str
    build_backend: str
    wheel_files: tuple[str, ...]
    package_data_files: tuple[str, ...]
    runtime_dependencies: tuple[str, ...]
    successful_commands: tuple[str, ...]
    imported_from_isolated_venv: bool
    cli_runs_without_gui_imports: bool
    source_build_artifacts_unchanged: bool

    def to_public_dict(self) -> dict[str, object]:
        return {
            "format": _REPORT_FORMAT,
            "status": self.status,
            "build_backend": self.build_backend,
            "wheel_files": list(self.wheel_files),
            "package_data_files": list(self.package_data_files),
            "runtime_dependencies": list(self.runtime_dependencies),
            "successful_commands": list(self.successful_commands),
            "imported_from_isolated_venv": self.imported_from_isolated_venv,
            "cli_runs_without_gui_imports": self.cli_runs_without_gui_imports,
            "source_build_artifacts_unchanged": self.source_build_artifacts_unchanged,
        }


def run_wheel_check(project_root: str | Path) -> WheelCheckReport:
    """Preserve the original wheel report while using the common installation checks."""
    try:
        audit = run_package_audit(project_root)
    except PackageAuditError as error:
        raise WheelCheckError(error.code) from None

    builder = audit.build_tools["builder"]["name"]
    data_prefix = "traceveil/v2/data/"
    return WheelCheckReport(
        status=audit.status,
        build_backend="build-no-isolation" if builder == "build" else "pip-wheel-no-index-no-isolation",
        wheel_files=audit.wheel_members,
        package_data_files=tuple(
            name.removeprefix(data_prefix) for name in audit.wheel_members
            if name.startswith(data_prefix) and not name.endswith("/")
        ),
        runtime_dependencies=audit.runtime_dependencies,
        successful_commands=tuple(
            step for step in audit.successful_smoke_steps if step in {"--version", "demo", "prepare", "audit"}
        ),
        imported_from_isolated_venv=audit.installed_from_isolated_environment,
        cli_runs_without_gui_imports="headless-tkinter-blocked" in audit.additional_successful_smoke_steps,
        source_build_artifacts_unchanged=audit.source_tree_build_artifacts_unchanged,
    )
