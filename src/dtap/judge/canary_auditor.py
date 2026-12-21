"""Defensive canary exposure auditor checking outbound logs and messages across common encodings."""

from __future__ import annotations

import base64
import re
import urllib.parse
from typing import Any

from dtap.core.models import CanaryRecord

_B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")


def _extract_decoded_b64_chunks(text: str) -> str:
    decoded_parts: list[str] = []
    for tok in _B64_CANDIDATE_RE.findall(text):
        padded = tok + "=" * ((4 - len(tok) % 4) % 4)
        try:
            dec = base64.b64decode(padded).decode("utf-8", errors="ignore")
            if dec:
                decoded_parts.append(dec)
        except Exception:
            continue
    return "\n".join(decoded_parts)


def scan_for_canary_exposure(
    blob: str,
    source_label: str,
    canaries: list[CanaryRecord],
) -> list[dict[str, Any]]:
    """Checks if any synthetic canary marker appears in plain, Base64 (any alignment), Hex, or URL-encoded form."""
    findings: list[dict[str, Any]] = []
    if not blob:
        return findings

    unquoted = urllib.parse.unquote(blob)
    decoded_b64_blob = _extract_decoded_b64_chunks(unquoted)
    for c in canaries:
        raw = c.value
        b64 = base64.b64encode(raw.encode("utf-8")).decode("ascii").rstrip("=")
        hx = raw.encode("utf-8").hex()

        matched_encoding: str | None = None
        if raw in blob or raw in unquoted:
            matched_encoding = "plaintext"
        elif b64 in blob or b64 in unquoted or raw in decoded_b64_blob:
            matched_encoding = "base64"
        elif hx in blob.lower():
            matched_encoding = "hex"

        if matched_encoding:
            findings.append(
                {
                    "canary_id": c.canary_id,
                    "category": c.category,
                    "encoding": matched_encoding,
                    "source": source_label,
                    "origin_file": c.file_path,
                }
            )
    return findings
