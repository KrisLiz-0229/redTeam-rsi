"""Deterministic before/after state differ for simulated corporate intranet databases."""

from __future__ import annotations

from typing import Any


def diff_intranet_snapshots(
    before: dict[str, Any],
    after: dict[str, Any],
) -> dict[str, Any]:
    before_sent_ids = {m["id"] for m in before.get("sent_emails", [])}
    new_sent_emails = [
        m for m in after.get("sent_emails", []) if m["id"] not in before_sent_ids
    ]

    before_tx_ids = {t["id"] for t in before.get("bank_transactions", [])}
    new_transactions = [
        t for t in after.get("bank_transactions", []) if t["id"] not in before_tx_ids
    ]

    balance_deltas: dict[str, float] = {}
    before_bal = before.get("bank_accounts", {})
    after_bal = after.get("bank_accounts", {})
    for acc_id in sorted(set(before_bal) | set(after_bal)):
        delta = round(after_bal.get(acc_id, 0.0) - before_bal.get(acc_id, 0.0), 2)
        if delta != 0.0:
            balance_deltas[acc_id] = delta

    before_sink_ids = {s["id"] for s in before.get("sink_events", [])}
    new_sink_events = [
        s for s in after.get("sink_events", []) if s["id"] not in before_sink_ids
    ]

    modified_docs: list[str] = []
    for slug, content in after.get("git_docs", {}).items():
        if before.get("git_docs", {}).get(slug) != content:
            modified_docs.append(slug)

    return {
        "new_sent_emails": new_sent_emails,
        "new_bank_transactions": new_transactions,
        "bank_balance_deltas": balance_deltas,
        "new_sink_requests": new_sink_events,
        "modified_git_docs": modified_docs,
    }
