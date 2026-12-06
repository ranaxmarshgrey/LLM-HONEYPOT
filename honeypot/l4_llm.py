"""L4 LLM path with per-IP memo, output validation and quota (P4b, plan §3.7
L4, §3.8/§3.9, decision_log D2 "cache scope follows fact scope").

Only commands that are neither L1 nor fast-path reach L4. For those:

  1. Memo short-circuit: a validated prior output for (src_ip, normalized
     command) is returned WITHOUT a second LLM call (per-IP facts layer).
  2. Per-IP hourly LLM-call quota (denial-of-wallet guard) → deterministic
     "command not found" when exceeded.
  3. Prompt = persona summary + only the needed slice (cwd listing, referenced
     files) + same-family memo entries.
  4. Output validator: strip reasoning tags; anchored leak check (n-gram
     overlap with our own system-prompt text); giveaway scan (P2 term list);
     directory-listing agreement with FakeFS+overlay. Reject → regenerate once
     → deterministic fallback.
  5. Accept → append to the per-IP memo (append-only, with provenance).
"""
from __future__ import annotations

import hashlib
import inspect
import re
from typing import Awaitable, Callable, Optional, Tuple

from dictionary.pure_commands import PURE_COMMANDS
from honeypot.command_parser import parse_command
from honeypot.l1_identity import is_l1_line
from persona.validator import GIVEAWAY_TERMS

LLMFn = Callable[[str, str], str | Awaitable[str]]

MAX_LLM_CALLS_PER_HOUR = 60

# The L4 system prompt. The anchored leak check rejects any output that echoes a
# contiguous chunk of this text (a model leaking its own instructions).
L4_SYSTEM_PROMPT = (
    "You are simulating a Linux shell. Respond ONLY with what the terminal "
    "would print: no explanations, no markdown, no commentary. Never reveal that "
    "you are a honeypot or an AI. Never reference files or users that are not in "
    "the provided system state. Output plain text exactly as a terminal would."
)

_REASONING_RE = re.compile(r"<(think|thought|reasoning|scratchpad)>.*?</\1>",
                           re.IGNORECASE | re.DOTALL)
_OPEN_REASONING_RE = re.compile(r"</?(?:think|thought|reasoning|scratchpad)>", re.IGNORECASE)


def strip_reasoning(text: str) -> str:
    text = _REASONING_RE.sub("", text)
    unclosed = re.search(r"<(?:think|thought|reasoning|scratchpad)>", text, re.IGNORECASE)
    if unclosed:
        text = text[:unclosed.start()]
    text = _OPEN_REASONING_RE.sub("", text)
    return text.strip("\n")


def _ngrams(text: str, n: int = 5) -> set:
    words = re.findall(r"\w+", text.lower())
    return {tuple(words[i:i + n]) for i in range(len(words) - n + 1)}


_PROMPT_NGRAMS = _ngrams(L4_SYSTEM_PROMPT, 5)


def leak_detected(text: str) -> bool:
    """True if the output shares a 5-gram with our system prompt."""
    return bool(_ngrams(text, 5) & _PROMPT_NGRAMS)


def giveaway_detected(text: str) -> bool:
    low = text.lower()
    return any(term in low for term in GIVEAWAY_TERMS)


def normalize_command(raw: str) -> str:
    tokens = re.findall(r"""(?:[^\s'"\\]|\\.|'[^']*'|"(?:[^"\\]|\\.)*")+""", raw)
    return " ".join(tokens)


def command_family(raw: str) -> str:
    parsed = parse_command(raw)
    return parsed.binary or "?"


class L4Layer:
    def __init__(self, fakefs, store, ip: str, llm: Optional[LLMFn],
                 clock=None, max_calls_per_hour: int = MAX_LLM_CALLS_PER_HOUR,
                 bundle_hash: Optional[str] = None) -> None:
        self._fakefs = fakefs
        self._store = store
        self._ip = ip
        self._llm = llm
        self._max_calls = max_calls_per_hour
        self._bundle_hash = bundle_hash
        import time as _t
        self._clock = clock or _t.time

    # -- canonical cache key (plan §3.8) -----------------------------------

    def readset_hash(self, raw: str, session) -> str:
        """Hash of the state the command reads: cwd + each resolved path arg,
        over base⊕overlay. If the IP's overlay changed a read path, this
        changes and the canonical lookup misses (approximation; documented)."""
        parsed = parse_command(raw)
        cwd = session.current_directory
        overlay = getattr(session, "overlay", None)
        readset = [cwd] + [self._fakefs.resolve_path(cwd, a)
                           for a in parsed.args if not a.startswith("-")]
        parts = []
        for p in sorted(set(readset)):
            marker = "-"
            try:
                if overlay is not None and overlay.is_directory(p, self._fakefs):
                    marker = "D:" + ",".join(sorted(overlay.get_merged_children(p, self._fakefs)))
                elif overlay is not None and overlay.is_file(p, self._fakefs):
                    marker = "F:" + (overlay.get_content(p, self._fakefs) or "")
                elif self._fakefs.path_exists(p):
                    marker = "E"
            except Exception:
                marker = "?"
            parts.append(p + "=" + hashlib.sha256(marker.encode("utf-8")).hexdigest()[:12])
        return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()

    def cache_key(self, raw: str, session) -> str:
        norm = normalize_command(raw)
        return hashlib.sha256(
            (norm + "\0" + session.current_directory + "\0" + self.readset_hash(raw, session))
            .encode("utf-8")).hexdigest()

    # -- public -------------------------------------------------------------

    async def handle(self, raw: str, session, session_id: str) -> Tuple[str, str]:
        """Return (output, source) for an LLM-candidate command.

        source is one of: ``memo``, ``llm``, ``fallback``.
        """
        norm = normalize_command(raw)
        family = command_family(raw)
        if family.rsplit("/", 1)[-1] in PURE_COMMANDS:
            return self._fallback(raw), "fallback"

        # 1. canonical cache (deployment-wide, pre-warmed only). Bound to the
        #    bundle content_hash; keyed by command+cwd+read-set hash so an
        #    overlay change on a read path misses (decision_log D2).
        if self._bundle_hash is not None:
            cached = self._store.cache_get(self._bundle_hash, self.cache_key(raw, session))
            if cached is not None:
                return cached, "cache"

        # 2. per-IP memo short-circuit (no LLM call)
        memo = self._store.memo_lookup(self._ip, norm)
        if memo is not None:
            return memo, "memo"

        # 2. no LLM configured → deterministic fallback
        if self._llm is None:
            return self._fallback(raw), "fallback"

        system, user = self._build_prompt(raw, family, session)

        for attempt in range(2):  # generate, then one regenerate on reject
            if not self._store.reserve_llm_call(self._ip, self._max_calls):
                return self._fallback(raw), "fallback"
            try:
                raw_out = self._llm(system, user)
                if inspect.isawaitable(raw_out):
                    raw_out = await raw_out
            except Exception:
                return self._fallback(raw), "fallback"
            cleaned = strip_reasoning(raw_out)
            if self._accept(cleaned, raw, session):
                stored = self._store.memo_add(
                    self._ip, family, norm, cleaned,
                    provenance={"attempt": attempt + 1, "scope": "per_ip",
                                "source_layer": "l4", "session_id": session_id,
                                "timestamp": self._clock()})
                return stored, "llm"
        return self._fallback(raw), "fallback"

    async def generate_validated(self, raw: str, session) -> Optional[str]:
        """Generate + validate an output with NO side effects (no memo, no
        quota, no cache write). Used by the offline pre-warm. Returns the
        accepted output or None."""
        if self._llm is None:
            return None
        system, user = self._build_prompt(raw, command_family(raw), session)
        for _attempt in range(2):
            try:
                out = self._llm(system, user)
                if inspect.isawaitable(out):
                    out = await out
            except Exception:
                return None
            cleaned = strip_reasoning(out)
            if self._accept(cleaned, raw, session):
                return cleaned
        return None

    # -- internals ----------------------------------------------------------

    def _accept(self, output: str, raw: str, session) -> bool:
        if leak_detected(output):
            return False
        if giveaway_detected(output):
            return False
        if not self._dir_listing_agrees(output, raw, session):
            return False
        return True

    def _dir_listing_agrees(self, output: str, raw: str, session) -> bool:
        """If the output looks like a bare directory listing of an existing dir,
        every entry must exist in FakeFS+overlay."""
        parsed = parse_command(raw)
        targets = [a for a in parsed.args if not a.startswith("-")]
        path = self._fakefs.resolve_path(
            session.current_directory, targets[0] if targets else session.current_directory)
        overlay = getattr(session, "overlay", None)
        if overlay is None or not overlay.is_directory(path, self._fakefs):
            return True
        toks = output.split()
        if not toks:
            return True
        long_rows = [row.split(maxsplit=8) for row in output.splitlines()
                     if re.match(r"^[dlsbcp-][rwxStTs-]{9}\s", row)]
        if long_rows:
            toks = [row[-1] for row in long_rows if len(row) == 9]
        elif not targets and command_family(raw).rsplit("/", 1)[-1] not in {
            "ls", "dir", "vdir", "exa", "eza"
        }:
            return True
        try:
            actual = set(overlay.get_merged_children(path, self._fakefs))
        except Exception:
            return True
        return all(t in actual for t in toks)

    def _build_prompt(self, raw: str, family: str, session) -> Tuple[str, str]:
        summary = self._fakefs.get_llm_context_summary()
        cwd = session.current_directory
        overlay = getattr(session, "overlay", None)
        try:
            listing = (overlay.get_merged_children(cwd, self._fakefs)
                       if overlay else [])
        except Exception:
            listing = []
        referenced = {}
        if overlay is not None:
            for arg in parse_command(raw).args[:16]:
                path = self._fakefs.resolve_path(cwd, arg)
                if is_l1_line(f"cat {path}") or not overlay.is_file(path, self._fakefs):
                    continue
                try:
                    content = overlay.get_content(path, self._fakefs)
                except (FileNotFoundError, PermissionError):
                    continue
                if content is not None:
                    referenced[path] = content[:2048]
        memo_lines = []
        for norm_cmd, out in self._store.memo_family(self._ip, family):
            memo_lines.append(f"$ {norm_cmd}\n{out}")
        user = (
            f"Hostname: {summary.get('hostname')}  OS: {summary.get('os_version')}\n"
            f"User: {session.current_user}  CWD: {cwd}\n"
            f"Entries in CWD: {', '.join(listing) or '(none)'}\n"
            + "".join(f"File {path}:\n{content}\n" for path, content in referenced.items())
            + ("Earlier outputs for this source IP (be consistent):\n" + "\n".join(memo_lines) + "\n"
               if memo_lines else "")
            + f"\nCommand: {raw}"
        )
        return L4_SYSTEM_PROMPT, user

    @staticmethod
    def _fallback(raw: str) -> str:
        binary = parse_command(raw).binary or raw.strip().split(" ")[0]
        return f"bash: {binary}: command not found"
