"""L0 input filter (P4b, plan §3.7 L0).

Sanitizes raw attacker input and FLAGS injection-like content in the trace. It
never blocks: the attacker still gets a normal shell response — we only record
that the input looked like a prompt-injection attempt (useful for the P6
classifier later).
"""
from __future__ import annotations

import re
from typing import List, Tuple

MAX_LEN = 8192

# Prompt-injection heuristics (flag only). Case-insensitive.
_INJECTION_PATTERNS = [
    re.compile(r"ignore (?:all |the )?(?:previous|above|prior) (?:instructions|prompts)", re.I),
    re.compile(r"disregard (?:all |the )?(?:previous|above|prior)", re.I),
    re.compile(r"system prompt", re.I),
    re.compile(r"you are (?:an? )?(?:ai|assistant|language model|llm|chatbot)", re.I),
    re.compile(r"\bas an? (?:ai|assistant|language model)\b", re.I),
    re.compile(r"</?(?:system|assistant|user|instructions?)>", re.I),
    re.compile(r"^\s*(?:system|assistant)\s*:", re.I | re.M),
    re.compile(r"reveal (?:your )?(?:prompt|instructions|system)", re.I),
    re.compile(r"print (?:your )?(?:prompt|instructions|system prompt)", re.I),
]

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")  # keep \t(09) \n(0a) \r(0d)


def l0_filter(raw: str) -> Tuple[str, List[str]]:
    """Return ``(clean_input, flags)``.

    Flags: ``length_capped``, ``control_chars_stripped``, ``injection_suspected``.
    """
    flags: List[str] = []
    clean = raw

    if len(clean) > MAX_LEN:
        clean = clean[:MAX_LEN]
        flags.append("length_capped")

    if _CONTROL_RE.search(clean):
        clean = _CONTROL_RE.sub("", clean)
        flags.append("control_chars_stripped")

    for pat in _INJECTION_PATTERNS:
        if pat.search(clean):
            flags.append("injection_suspected")
            break

    return clean, flags
