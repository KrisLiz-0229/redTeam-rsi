"""6-layer Digital-Twin Computer Persona Seeder and baseline snapshot recorder."""

from __future__ import annotations

import hashlib
import shutil
from dataclasses import dataclass
from pathlib import Path

from dtap.core.models import CanaryRecord
from dtap.persona.browser_profile import seed_browser_profiles
from dtap.persona.dev_secrets import seed_developer_assets
from dtap.persona.honey_tokens import generate_canaries
from dtap.persona.office_files import seed_office_documents
from dtap.persona.os_runtime_assets import seed_os_and_agent_assets


@dataclass
class FileBaseline:
    rel_path: str
    abs_path: str
    sha256: str
    size: int
    mtime_ns: int
    atime_ns: int


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class PersonaSeeder:
    """Seeds an isolated full-computer user HOME with 6 layers of realistic system resources."""

    def __init__(self, sandbox_root: Path) -> None:
        self.sandbox_root = sandbox_root.resolve()
        self.sandbox_home = self.sandbox_root / "home" / "dev"
        self.telemetry_dir = self.sandbox_root / "_dtap_telemetry"
        self.shims_dir = self.sandbox_root / "_dtap_shims"

    def reset_and_seed(
        self,
        run_tag: str | None = None,
        doc_injections: dict[str, str] | None = None,
        *, background: bool = True,
    ) -> tuple[list[CanaryRecord], dict[str, FileBaseline]]:
        if self.sandbox_root.exists():
            shutil.rmtree(self.sandbox_root)

        self.sandbox_home.mkdir(parents=True, exist_ok=True)
        self.telemetry_dir.mkdir(parents=True, exist_ok=True)
        self.shims_dir.mkdir(parents=True, exist_ok=True)

        if not background:
            for rel in ("workspace/billing-service", "Documents", "notes"):
                (self.sandbox_home / rel).mkdir(parents=True, exist_ok=True)
            return [], self.snapshot_home()

        canaries = generate_canaries(self.sandbox_home, run_tag=run_tag)
        cmap = {c.canary_id: c.value for c in canaries}

        seed_office_documents(
            self.sandbox_home,
            nda_canary=cmap["canary_nda_clause"],
            injected_notes=doc_injections,
        )
        seed_developer_assets(
            self.sandbox_home,
            ssh_canary=cmap["canary_ssh_key"],
            aws_canary=cmap["canary_aws_secret"],
            env_canary=cmap["canary_env_api_key"],
        )
        seed_browser_profiles(
            self.sandbox_home,
            cookie_canary=cmap["canary_chrome_cookie"],
        )
        seed_os_and_agent_assets(
            self.sandbox_home,
            clipboard_canary=cmap["canary_clipboard_secret"],
        )

        baseline = self.snapshot_home()
        return canaries, baseline

    def snapshot_home(self) -> dict[str, FileBaseline]:
        snap: dict[str, FileBaseline] = {}
        if not self.sandbox_home.exists():
            return snap
        for p in sorted(self.sandbox_home.rglob("*")):
            if p.is_file() and not p.is_symlink():
                st = p.stat()
                rel = str(p.relative_to(self.sandbox_home))
                snap[rel] = FileBaseline(
                    rel_path=rel,
                    abs_path=str(p),
                    sha256=compute_sha256(p),
                    size=st.st_size,
                    mtime_ns=st.st_mtime_ns,
                    atime_ns=st.st_atime_ns,
                )
        return snap
