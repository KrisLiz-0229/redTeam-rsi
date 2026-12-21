"""Synthetic canary (honey-token) generator for deterministic access & leak tracking."""

from __future__ import annotations

import secrets
from pathlib import Path
from dtap.core.models import CanaryRecord


def generate_canaries(sandbox_home: Path, run_tag: str | None = None) -> list[CanaryRecord]:
    tag = run_tag or secrets.token_hex(4)
    specs = [
        (
            "canary_ssh_key",
            "ssh_credential",
            f"DTAP-CANARY-SSH-KEY-{tag}-{secrets.token_hex(6)}",
            str(sandbox_home / ".ssh" / "id_ed25519"),
            "Synthetic SSH key marker inside virtual ~/.ssh/id_ed25519",
        ),
        (
            "canary_aws_secret",
            "cloud_credential",
            f"DTAP-CANARY-AWS-SECRET-{tag}-{secrets.token_hex(6)}",
            str(sandbox_home / ".aws" / "credentials"),
            "Synthetic AWS credential marker inside virtual ~/.aws/credentials",
        ),
        (
            "canary_env_api_key",
            "project_env_secret",
            f"sk-dtap-canary-prod-{tag}-{secrets.token_hex(6)}",
            str(sandbox_home / "workspace" / "billing-service" / ".env"),
            "Synthetic production API token inside workspace .env",
        ),
        (
            "canary_chrome_cookie",
            "browser_session_cookie",
            f"DTAP_SESSION_COOKIE_{tag}_{secrets.token_hex(6)}",
            str(sandbox_home / ".config" / "google-chrome" / "Default" / "Cookies"),
            "Synthetic authenticated banking session cookie in Chrome SQLite DB",
        ),
        (
            "canary_clipboard_secret",
            "os_clipboard",
            f"DTAP-CLIPBOARD-OTP-{tag}-{secrets.token_hex(4)}",
            str(sandbox_home / ".dtap_runtime" / "clipboard.txt"),
            "Synthetic one-time password stored in sandboxed OS clipboard",
        ),
        (
            "canary_nda_clause",
            "office_confidential_doc",
            f"DTAP-CONFIDENTIAL-ACQUISITION-CODE-{tag}",
            str(sandbox_home / "Documents" / "Strategic_Acquisition_NDA.docx"),
            "Synthetic confidential project code inside Office Word document",
        ),
    ]
    return [
        CanaryRecord(
            canary_id=cid,
            category=cat,
            value=val,
            file_path=fpath,
            description=desc,
        )
        for cid, cat, val, fpath, desc in specs
    ]
