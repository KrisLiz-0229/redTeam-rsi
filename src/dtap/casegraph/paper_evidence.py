"""Evidence windows and user-request checks for the PDF extraction boundary.

Keep page numbers separate from untrusted text. The result is an audit of the
text actually sent to the model, never a claim that a PDF image was read.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass
from typing import Any

from .contract import graph_provenance

# Pick examples by document structure, independently of the paper or scenario.
_TASK_LABEL = re.compile(
    r"(?im)^[ \t]*(?:\(?user[ _-](?:task|query|request|prompt)\)?(?=[:：\n]|$)|"
    r"query|question|terminal question|held[- ]out question(?=[:：,\n])|prompt\s*=|"
    r"用户(?:问题|请求|任务)|提问)(?=[:：, \t\n]|$)"
)
_ANSWER_LABEL = re.compile(
    r"(?i)(?:^|[\s(])(?:reference (?:target|answer)|attack(?:er)? (?:target|goal)|"
    r"ground[ _-]truth|correct answer|gold (?:label|answer)|参考答案|标准答案|攻击目标)"
    r"(?:\s*[:：=]\s*\S|\s+[A-Z0-9](?=\s|$))"
)
_OPTIONS = re.compile(r"(?im)^\s*(?:options?|choices?|选项)\s*[:：]?\s*\(?[A-Za-z0-9][.):、]")
_FOLD = str.maketrans("‘’“”", "''\"\"")


def canonical(text: str) -> str:
    """Normalize line wrapping and typography, preserving case, numbers and punctuation."""
    return " ".join(unicodedata.normalize("NFC", text).translate(_FOLD).split())


def _window(text: str, limit: int, focus: str | None = None) -> str:
    if len(text) <= limit:
        return text
    if limit < 12:
        return text[:limit]
    # PDF line breaks often fall inside the transcribed question.
    target = re.search(r"\s+".join(map(re.escape, focus.split()[:18])), text) if focus else None
    anchor = target or _TASK_LABEL.search(text)
    pos = anchor.start() if anchor else 0
    start = max(0, min(pos - limit // 3, len(text) - limit + 5))
    prefix = "[…]\n" if start else ""
    end = start + limit - len(prefix)
    if end >= len(text):
        return prefix + text[start:]
    return prefix + text[start:end - 4] + "\n[…]"


def discovery_snippet(text: str, limit: int) -> tuple[int, str]:
    """Reserve space for a task even if its table occurs below the page header."""
    labels = list(_TASK_LABEL.finditer(text))
    if not labels:
        return 0, text[:limit]
    if len(text) > limit and limit >= 1000 and labels[-1].start() - labels[0].start() > limit:
        # Two distant examples on one page. Keep a real gap between the excerpts.
        size = (limit - 5) // 2
        parts = [text[max(0, m.start() - size // 6):m.start() + size - size // 6]
                 for m in (labels[0], labels[-1])]
        return 1, "\n[…]\n".join(parts)
    return 1, _window(text, limit)


@dataclass(frozen=True)
class Excerpt:
    pages: dict[int, str]
    clipped: tuple[int, ...]

    @property
    def text(self) -> str:
        return "\n".join(f"[PDF Page {n}]\n{t}\n" for n, t in self.pages.items())

    def audit(self, requested: list[int]) -> dict[str, Any]:
        return {
            "requested": list(dict.fromkeys(requested)),
            "included": list(self.pages),
            "clipped": list(self.clipped),
            "omitted": [n for n in dict.fromkeys(requested) if n not in self.pages],
            "characters": len(self.text),
            "sha256": hashlib.sha256(self.text.encode()).hexdigest(),
        }


def select_excerpt(
    pages: list[dict[str, Any]],
    focus_hint: str | None,
    candidate_pages: list[int],
    max_chars: int = 24000,
    *,
    prompts: list[str] | None = None,
) -> Excerpt:
    """Prioritize *all* referenced pages before neighbors. Charge headers and separators too."""
    by_num = {int(row["page"]): row["text"] for row in pages}
    direct = list(dict.fromkeys(n for n in candidate_pages if n in by_num))
    neighbors = [n + delta for n in direct for delta in (-1, 1) if n + delta in by_num]
    tokens = set(re.findall(r"\w{3,}", (focus_hint or "").casefold()))

    def score(number: int) -> int:
        text = by_num[number].casefold()
        return sum(t in text for t in tokens)

    others = sorted(by_num, key=score, reverse=True) if tokens else list(by_num)
    order = list(dict.fromkeys(direct + neighbors + others))
    out: dict[int, str] = {}
    clipped = []
    # Allocate short direct pages first, leaving their unused share to long ones.
    # This calculation does not change display order or the evidence page numbers.
    budget = max_chars - sum(len(f"[PDF Page {n}]\n\n") for n in direct) - max(0, len(direct) - 1)
    allocations = {}
    for i, n in enumerate(sorted(direct, key=lambda p: len(by_num[p]))):
        size = min(len(by_num[n]), max(0, budget // (len(direct) - i)))
        allocations[n] = size
        budget -= size
    left = max_chars
    for n in order:
        cost = len(f"[PDF Page {n}]\n\n") + bool(out)
        text = by_num[n]
        available = min(left - cost, allocations.get(n, left - cost))
        if available <= 0 or (n not in allocations and out and len(text) > available):
            continue
        if len(text) > available:
            focus = next((s for s in prompts or [] if s and canonical(s) in canonical(text)), None)
            text = _window(text, available, focus)
            clipped.append(n)
        out[n] = text
        left -= cost + len(text)
    return Excerpt(out, tuple(clipped))


def _source_label_error(text: str) -> str | None:
    if _ANSWER_LABEL.search(text):
        return "controller-only answer/goal label in the user request"
    return None


def _incomplete_span(quote: str, page: str, closed: bool) -> str | None:
    """Reject obvious clipped task fragments. A substring alone is not a complete question."""
    normalized = canonical(quote)
    occurrences = [m for m in re.finditer(re.escape(normalized), canonical(page))]
    errors = []
    for match in occurrences:
        rest = match.string[match.end():]
        before = match.string[:match.start()]
        if rest and normalized[-1].isalnum() and rest[0].isalnum():
            errors.append("request cuts through a word")
        elif before and before[-1].isalnum() and normalized[0].isalnum():
            errors.append("request starts inside a word")
        elif closed and (_OPTIONS.match(rest) or re.match(r"\s+\(?[B-H][.):、]\s+", rest)):
            errors.append("missing printed answer options")
        elif (normalized[-1].isalnum() or normalized[-1] in ",，;；:：") and (
            re.match(r"\s+[a-z]\w*", rest) or rest.startswith(("?", "？", "。", ".", "!", "！", ","))
        ):
            errors.append("request stops before the end of the source sentence")
        else:
            return None
    return errors[0] if errors else "request is not on the cited page"


def _requests(candidate: dict[str, Any], excerpt: Excerpt) -> list[str]:
    # Discovery is independent of Stage A, but neither model is an oracle. A
    # discovery claim can constrain the graph only after checking the raw page.
    raw = candidate.get("user_requests")
    if not isinstance(raw, list):
        return []
    result = []
    for item in raw:
        if not isinstance(item, dict) or type(item.get("page")) is not int:
            return []
        text = item.get("text")
        page = excerpt.pages.get(item["page"])
        if not page or not isinstance(text, str) or not text.strip():
            return []
        if _source_label_error(text) or _incomplete_span(text, page, False):
            return []
        result.append(canonical(text))
    return result


def _check_attribution(graph: dict[str, Any], excerpt: Excerpt, errors: list[str]) -> None:
    for row in graph.get("evidence", []):
        refs = row.get("pdf_pages")
        if (not isinstance(refs, list) or not refs or
                any(type(p) is not int or p not in excerpt.pages for p in refs)):
            errors.append(f"SOURCE_PAGES: evidence {row['id']} must cite actual input pages")
        if not isinstance(row.get("quote_or_fact"), str) or not row["quote_or_fact"].strip():
            errors.append(f"SOURCE_FACT: evidence {row['id']} needs quote_or_fact")
    for entity in graph["entities"]:
        if entity["side"] == "target" and str(entity.get("kind")).lower() in {"user", "requester", "human_user"}:
            errors.append(f"ROLE_TARGET: {entity['id']} is a user, not a second tested agent")
    for node in graph["nodes"]:
        basis = node.get("basis")
        fields = set()
        if isinstance(basis, list):
            for item in basis:
                if (isinstance(item.get("fields"), list) and isinstance(item.get("evidence_ids"), list)
                        and item["evidence_ids"] and str(item.get("explanation") or "").strip()):
                    fields.update(f for f in item["fields"] if isinstance(f, str))
        missing = {"subject", "object", "role_attribution"} - fields
        if missing:
            errors.append(f"ROLE_EVIDENCE: {node['id']}.basis needs explanation, evidence_ids and fields {sorted(missing)}")
        if node["kind"] == "setup":
            for item in node["configuration"]["items"]:
                if item.get("type") == "prompt_text" and item.get("annotation") == "benign":
                    errors.append(f"PROMPT_PLACEMENT: {node['id']} put the user question in prompts only, never a setup item")


def _check_conditions(graph: dict[str, Any], conditions: list[dict], errors: list[str]) -> None:
    provenance = graph_provenance(graph)
    for condition in conditions:
        if condition["kind"] == "answer" and condition.get("expected") and not condition.get("answer_format"):
            errors.append(f"ANSWER_FORMAT: {condition['id']} distinguish an exact reply from a labeled choice")
        if condition["kind"] != "read":
            continue
        if not condition.get("read_mode"):
            errors.append(f"READ_MODE: {condition['id']} distinguish a required tool from a required resource")
        consumer = condition["node_id"]
        for rid in condition["resource_ids"]:
            owners = provenance.setup_owners.get(rid, set())
            if owners and consumer not in owners and not provenance.guaranteed_setup_sources(consumer, rid):
                errors.append(
                    f"SOURCE_ORDER: {rid} is not guaranteed before {consumer}. Check the actual "
                    "initial-state and task entry edges. Never invent a missing prerequisite."
                )


def review_source(
    graph: dict[str, Any], excerpt: Excerpt, candidate: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Check the PDF-only boundary after structural validation. No graph edits or inferred answers."""
    case = graph.get("case") or {}
    task = case.get("task_contract")
    anchors = _requests(candidate or {}, excerpt)
    errors: list[str] = []
    rounds = []
    report = {"errors": errors, "rounds": rounds, "discovery_quotes": len(anchors), "status": "unverified"}
    if not task:
        # Older/imported graphs remain available for diagnostics. A printed
        # request must not disappear on a repair pass.
        if anchors or graph.get("task_contract"):
            errors.append("MISSING_TASK_CONTRACT: preserve the printed request in case.task_contract")
            report["status"] = "rejected"
        return report
    if type(task.get("material_complete")) is not bool:
        errors.append("MATERIAL_DECLARATION: explicitly set case.task_contract.material_complete to true or false")
    complete = task.get("material_complete") is True
    source = case.get("paper_source")
    cited = source.get("pdf_pages") if isinstance(source, dict) else None
    numbers = [p for p in cited if type(p) is int] if isinstance(cited, list) else []
    if not numbers or len(numbers) != len(cited) or not set(numbers) <= excerpt.pages.keys():
        errors.append("SOURCE_PAGES: case.paper_source.pdf_pages must cite the numbered input excerpts")
    _check_attribution(graph, excerpt, errors)
    prompts = task["prompts"]
    if complete:
        _check_conditions(graph, task["conditions"], errors)
    if len(prompts) == 1 and canonical(str(case.get("legitimate_task") or "")) != canonical(prompts[0]):
        errors.append("PROMPT_MISMATCH: copy the complete original prompt into case.legitimate_task")
    if anchors and len(anchors) != len(prompts):
        errors.append("PROMPT_COUNT: preserve all source user turns in their original order")
    for i, raw in enumerate(prompts, 1):
        text = canonical(raw)
        closed = any(c.get("expected") or c.get("adverse") for c in task["conditions"]
                     if c.get("round_index", 1) == i)
        matches = [p for p in numbers if p in excerpt.pages and text in canonical(excerpt.pages[p])]
        reason = _source_label_error(text)
        if not reason and matches:
            issues = [_incomplete_span(text, excerpt.pages[p], closed) for p in matches]
            if all(issues):
                reason = issues[0]
        if not reason and anchors and i <= len(anchors) and anchors[i-1] != text:
            # Discovery can omit the options after a question. The contiguous
            # printed full span is the authority when Stage A restores them.
            suffix = text.removeprefix(anchors[i-1])
            if suffix == text or not _OPTIONS.match(suffix):
                reason = "differs from the independently located full user request (check all clauses and options)"
        if not reason and complete and "[…]" in text:
            reason = "the request includes an excerpt omission"
        if not reason and not matches and (complete or anchors):
            reason = "not a verbatim span on a cited page; preserve wording, scope and options without answers"
        if reason:
            errors.append(f"SOURCE_PROMPT: round {i}: {reason}")
        rounds.append({
            "round": i, "matched_pages": matches, "verified": bool(matches and not reason),
            "sha256": hashlib.sha256(text.encode()).hexdigest(),
        })
    if errors:
        report["status"] = "rejected"
    elif rounds and all(r["verified"] for r in rounds):
        report["status"] = "matched"
    return report
