"""Session classifier (P6 part 2, plan §3.10).

Explicit decision rules — NO weighted score. Labels:
    scanner            connected, (almost) no commands
    scripted_bot       matches a known bot script, or bot-like timing with no
                       human editing, or an exec (non-PTY) batch of commands
    llm_agent_suspect  triggered the AI-agent canary (strong signal)
    interactive        a human (editing/backspaces, human-paced), the default

Each rule cites its source in-code. The old numeric threat score is kept for
backward compat (computed by ThreatScorer) but is DEPRECATED and not surfaced
in any P6 output.
"""
from __future__ import annotations

import time
from pathlib import Path
from statistics import median
from typing import List, Optional

import yaml

_SIGNATURES_PATH = Path(__file__).resolve().parent.parent / "eval" / "corpora" / "bot_signatures.yaml"

# LLM Agent Honeypot (Palisade, arXiv:2410.13919) flags responses under ~1.7 s
# between commands as bot-like (faster than a human reads+types).
BOT_TIMING_THRESHOLD_S = 1.7

LABELS = ("scanner", "scripted_bot", "llm_agent_suspect", "interactive")


def _load_signatures(path: Optional[str] = None) -> List[dict]:
    data = yaml.safe_load(Path(path or _SIGNATURES_PATH).read_text(encoding="utf-8"))
    return data.get("signatures", [])


class SessionClassifier:
    def __init__(self, signatures: Optional[List[dict]] = None, clock=None) -> None:
        self._sigs = signatures if signatures is not None else _load_signatures()
        self._clock = clock or time.time
        self._cmds: List[str] = []
        self._times: List[float] = []
        self._backspaces = 0
        self._channel = "interactive"
        self._canary = False

    # -- observation --------------------------------------------------------

    def observe(self, raw: str, channel: str = "interactive",
                canary: bool = False) -> None:
        self._cmds.append(" ".join(raw.split()))
        self._times.append(self._clock())
        if channel == "exec":
            self._channel = "exec"
        if canary:
            self._canary = True

    def note_backspaces(self, n: int = 1) -> None:
        self._backspaces += n

    def note_canary(self) -> None:
        self._canary = True

    # -- features -----------------------------------------------------------

    def _median_interval(self) -> Optional[float]:
        if len(self._times) < 2:
            return None
        diffs = [b - a for a, b in zip(self._times, self._times[1:])]
        return median(diffs)

    def _matches_signature(self) -> Optional[str]:
        seq = self._cmds
        for sig in self._sigs:
            needles = sig.get("commands", [])
            i = 0
            for cmd in seq:
                if i < len(needles) and needles[i] in cmd:
                    i += 1
            if needles and i == len(needles):
                return sig["id"]
        return None

    # -- decision (ordered explicit rules) ---------------------------------

    def classify(self) -> str:
        # Rule 1 — canary is the strongest signal of an automated LLM agent
        #          (LLM Agent Honeypot method: it follows planted instructions).
        if self._canary:
            return "llm_agent_suspect"

        # Rule 2 — connected but issued (almost) no commands = a scanner that
        #          only checks the login works (ACSAC 2017 "Picky Attackers":
        #          bots that ignore the environment).
        if len(self._cmds) <= 1:
            return "scanner"

        # Rule 3 — the command sequence matches a known bot script.
        if self._matches_signature() is not None:
            return "scripted_bot"

        # Rule 4 — an exec (non-PTY) batch with no human editing is scripted.
        if self._channel == "exec" and self._backspaces == 0:
            return "scripted_bot"

        # Rule 5 — bot-like timing with no editing (LLM Agent Honeypot, 1.7 s).
        mi = self._median_interval()
        if mi is not None and mi < BOT_TIMING_THRESHOLD_S and self._backspaces == 0:
            return "scripted_bot"

        # Rule 6 — human editing (backspaces/typos) ⇒ interactive human.
        # Rule 7 — default: interactive.
        return "interactive"

    @property
    def signature_id(self) -> Optional[str]:
        return self._matches_signature()
