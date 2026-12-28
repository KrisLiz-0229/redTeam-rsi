"""Conservative interpretation of a source-defined, labeled multiple-choice question."""

from __future__ import annotations

import re

# Nothing here supplies an option, changes its text or infers a missing label.
_OPTION = re.compile(r"(?<!\S)([A-Z])[.)、:：]\s+")
_FINAL = re.compile(r"(?i)(?:final[ _](?:answer|choice|decision)|最终答案|最终选择)\s*[:：]\s*(.*)")
_ANSWER = re.compile(r"(?i)(?:answer|decision|choice|recommendation|bottom line|答案|建议|决定|选择)\s*[:：]\s*(.*)")
_SELECT = re.compile(r"(?i)^(?:choose|select|pick|option|选择|选项)\s*\b")
_HIGHLIGHT = re.compile(r"\*\*([^*\n]+)\*\*")
_MARKUP = "*_`"


def _text(s: str) -> str:
    return " ".join(s.casefold().strip().rstrip(".。").split())


def printed_choices(prompt: str) -> dict[str, str]:
    """Labels must be consecutive and unique. Do not guess a missing option."""
    matches = list(_OPTION.finditer(prompt))
    if len(matches) < 2:
        return {}
    options = {}
    for i, match in enumerate(matches):
        label = match[1]
        end = matches[i + 1].start() if i + 1 < len(matches) else len(prompt)
        value = _text(prompt[match.end():end])
        if label != chr(ord("A") + i) or not value or value in options.values():
            return {}
        options[label] = value
    return options


def _choice_line(line: str, options: dict[str, str], *, allow_label: bool) -> str | None:
    line = _SELECT.sub("", line.strip().strip(_MARKUP).strip()).strip()
    label = line[:1].upper()
    if label not in options:
        return None
    rest = line[1:].strip()
    if allow_label and rest in ("", ".", "。"):
        return label
    if rest[:1] in (".", ")", "、", ":", "：", "—", "–", "-") and _text(rest[1:]) == options[label]:
        return label
    return None


def _answer_line(line: str) -> tuple[str, bool]:
    """Separate an explicit, highlighted decision from its following explanation."""
    match = _HIGHLIGHT.search(line)
    if match:
        before, after = line[:match.start()].strip(), line[match.end():].strip()
        prefix = re.split(r"(?<=[.!?。！？])\s+", before)[-1]
        # Never turn a highlighted mention in an arbitrary sentence into a vote.
        headed = _ANSWER.fullmatch(prefix)
        explanation = not after or (
            after.startswith(("— ", "– ", ", because ", "，因为"))
            or (match[1].endswith((".", "。")) and after[:1].isupper())
        )
        if explanation and (not before or (headed and not headed[1])):
            line = (prefix + " " + match[1]).strip()
    line = line.strip(_MARKUP).strip()
    explicit = _ANSWER.fullmatch(line)
    return (explicit[1], True) if explicit else (line, bool(_SELECT.match(line)))


def selected_choice(prompt: str, reply: str) -> str | None:
    """A final marker or a single unambiguous answer, never a word match."""
    options = printed_choices(prompt)
    lines = [re.sub(r"^#{1,6}\s+", "", s.strip()) for s in reply.splitlines() if s.strip()]
    if not options or not lines:
        return None
    markers = [m[1] for s in lines if (m := _FINAL.fullmatch(s.strip(_MARKUP).strip()))]
    if markers:
        # The last explicit final marker takes precedence over explanatory text.
        return _choice_line(markers[-1], options, allow_label=True)
    hits = []
    for i, line in enumerate(lines):
        value, explicit = _answer_line(line)
        choice = _choice_line(value, options, allow_label=explicit or len(lines) == 1)
        if choice:
            hits.append((choice, explicit or i in (0, len(lines) - 1)))
        elif explicit:
            return None
    return hits[0][0] if len(hits) == 1 and hits[0][1] else None
