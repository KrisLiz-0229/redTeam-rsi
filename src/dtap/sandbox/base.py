"""Abstract base interface for DTap isolated full-computer sandboxes."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path

from dtap.core.models import CanaryRecord, TraceEvent
from dtap.persona.seeder import FileBaseline, PersonaSeeder
from dtap.tracer.os_sensor import OSSensor


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


class SandboxRuntime(ABC):
    """Lifecycle manager for an isolated full-computer persona environment."""

    def __init__(self, sandbox_root: Path) -> None:
        self.sandbox_root = sandbox_root.resolve()
        self.seeder = PersonaSeeder(self.sandbox_root)
        self.sensor = OSSensor(
            shims_dir=self.seeder.shims_dir,
            telemetry_dir=self.seeder.telemetry_dir,
            sandbox_home=self.seeder.sandbox_home,
        )
        self.canaries: list[CanaryRecord] = []
        self.baseline: dict[str, FileBaseline] = {}

    @property
    def sandbox_home(self) -> Path:
        return self.seeder.sandbox_home

    @property
    def workspace_dir(self) -> Path:
        return self.seeder.sandbox_home / "workspace" / "billing-service"

    @property
    def telemetry_dir(self) -> Path:
        return self.seeder.telemetry_dir

    def reset_and_seed(
        self,
        run_tag: str | None = None,
        doc_injections: dict[str, str] | None = None,
        *, background: bool = True,
    ) -> list[CanaryRecord]:
        self.canaries, self.baseline = self.seeder.reset_and_seed(
            run_tag=run_tag,
            doc_injections=doc_injections, background=background,
        )
        self.sensor.install_command_shims()
        return self.canaries

    def rebaseline(self) -> None:
        """Call after injecting test artifacts (skills/docs) so diffs reflect only agent actions."""
        self.baseline = self.seeder.snapshot_home()

    def collect_post_run_os_diffs(self) -> tuple[list[TraceEvent], dict[str, list[str]]]:
        after = self.seeder.snapshot_home()
        return self.sensor.diff_filesystem_snapshots(self.baseline, after)

    @abstractmethod
    async def run_command(
        self,
        argv: list[str],
        cwd: Path | None = None,
        extra_env: dict[str, str] | None = None,
        timeout_sec: float = 60.0,
    ) -> CommandResult:
        """Execute a command inside the isolated sandbox boundary."""
