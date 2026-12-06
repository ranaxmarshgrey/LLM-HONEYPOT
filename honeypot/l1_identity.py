"""L1 — deterministic identity & privilege layer (P4a, plan §3.7 L1).

Runs BEFORE the dictionary/LLM. Identity- and privilege-sensitive commands are
answered deterministically from the persona bundle (via FakeFS) and the runtime
time model, and such a command line is NEVER forwarded to the LLM — even when it
is hidden inside a pipe, a command chain, or a command substitution (MDPI
routing gap).

Rule: tokenize the line respecting quotes, ``;`` ``&&`` ``||`` ``|`` ``$(...)``
and backticks. If ANY leaf command is an L1 trigger, the WHOLE line is answered
by deterministic handlers — identity producers and sensitive file reads from L1,
other segments from the existing dictionary handlers, supported pipeline filters
(head/tail/grep/wc/cut/awk-print) applied over the output, and a realistic
"command not found" for anything else. The LLM is bypassed.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

from honeypot.command_parser import parse_command

# Binaries that are always L1.
L1_BINARIES = {
    "uname", "hostname", "id", "whoami", "groups", "getent", "w", "uptime",
    "sudo", "passwd", "ifconfig", "ip",
}
# File-reading binaries become L1 when they touch a sensitive path.
_FILE_READERS = {"cat", "head", "tail", "less", "more", "grep", "strings"}
_SENSITIVE_FILES = {"/etc/shadow", "/etc/sudoers", "/etc/passwd", "/etc/group"}
_SENSITIVE_PREFIXES = ("/proc/",)
# Command wrappers to look past (env VAR=, nohup, …). sudo is itself L1.
_WRAPPERS = {"nohup", "time", "command", "exec", "nice", "ionice", "env"}
# Pipeline filters L1 can apply over producer output.
_FILTERS = {"head", "tail", "grep", "wc", "cut", "awk", "sort", "uniq"}


# ---------------------------------------------------------------------------
# Tokenizer (quote/paren/backtick aware)
# ---------------------------------------------------------------------------

def _top_level_split(s: str, seps: Tuple[str, ...]) -> List[str]:
    """Split ``s`` on any separator in ``seps`` at depth 0, respecting quotes,
    ``$(...)``/``(...)`` nesting and backticks. Two-char seps take priority."""
    parts: List[str] = []
    buf = []
    i = 0
    depth = 0
    quote = None
    bt = False
    while i < len(s):
        c = s[i]
        if quote:
            buf.append(c)
            if c == quote:
                quote = None
            i += 1
            continue
        if bt:
            buf.append(c)
            if c == "`":
                bt = False
            i += 1
            continue
        if c in ("'", '"'):
            quote = c
            buf.append(c)
            i += 1
            continue
        if c == "`":
            bt = True
            buf.append(c)
            i += 1
            continue
        if c == "(":
            depth += 1
            buf.append(c)
            i += 1
            continue
        if c == ")":
            depth = max(0, depth - 1)
            buf.append(c)
            i += 1
            continue
        if depth == 0:
            matched = None
            for sep in sorted(seps, key=len, reverse=True):
                if s.startswith(sep, i):
                    matched = sep
                    break
            if matched:
                parts.append("".join(buf))
                buf = []
                i += len(matched)
                continue
        buf.append(c)
        i += 1
    parts.append("".join(buf))
    return [p.strip() for p in parts if p.strip()]


_SUBST_RE = re.compile(r"\$\(([^()]*)\)|`([^`]*)`")


def _substitutions(s: str) -> List[str]:
    """Inner command strings of every $(...) / `...` in ``s``."""
    out = []
    for m in _SUBST_RE.finditer(s):
        out.append((m.group(1) or m.group(2) or "").strip())
    return [x for x in out if x]


def chain_parts(raw: str) -> List[str]:
    return _top_level_split(raw, ("&&", "||", ";"))


def pipeline_stages(part: str) -> List[str]:
    return _top_level_split(part, ("|",))


def _effective_binary(stage: str) -> Tuple[str, List[str]]:
    """Binary + args of a stage, looking past env-assignments and wrappers."""
    parsed = parse_command(stage)
    toks = [parsed.binary] + list(parsed.args) if parsed.binary else []
    i = 0
    while i < len(toks):
        t = toks[i]
        if t in _WRAPPERS:
            i += 1
            while i < len(toks) and toks[i].startswith("-"):
                i += 1
            continue
        if "=" in t and not t.startswith("/"):
            i += 1
            continue
        break
    if i >= len(toks):
        return "", []
    return toks[i], toks[i + 1:]


def _is_sensitive_arg(arg: str) -> bool:
    return arg in _SENSITIVE_FILES or any(arg.startswith(p) for p in _SENSITIVE_PREFIXES)


def _stage_is_trigger(stage: str) -> bool:
    binary, args = _effective_binary(stage)
    if binary in L1_BINARIES:
        return True
    if binary in _FILE_READERS and any(_is_sensitive_arg(a) for a in args):
        return True
    return False


def _leaf_commands(raw: str) -> List[str]:
    """All leaf command strings (chain parts × pipeline stages × substitutions)."""
    leaves: List[str] = []
    for part in chain_parts(raw):
        for stage in pipeline_stages(part):
            leaves.append(stage)
            leaves.extend(_leaf_commands_of_subs(stage))
    return leaves


def _leaf_commands_of_subs(stage: str) -> List[str]:
    out: List[str] = []
    for sub in _substitutions(stage):
        out.append(sub)
        for st in pipeline_stages(sub):
            out.append(st)
            out.extend(_leaf_commands_of_subs(st))
    return out


def is_l1_line(raw: str) -> bool:
    """True if any leaf command of the line is an L1 trigger."""
    return any(_stage_is_trigger(leaf) for leaf in _leaf_commands(raw))


# ---------------------------------------------------------------------------
# L1 layer
# ---------------------------------------------------------------------------

class L1Result:
    __slots__ = ("text", "segments", "handlers", "fs_paths_touched")

    def __init__(self, text, segments, handlers, fs_paths_touched):
        self.text = text
        self.segments = segments
        self.handlers = handlers
        self.fs_paths_touched = fs_paths_touched


class L1Layer:
    """Deterministic handler for identity/privilege command lines."""

    def __init__(self, fakefs, time_model, registry_lookup,
                 cpu_model: str = "", cores: int = 0, mem_mb: int = 0) -> None:
        self._fakefs = fakefs
        self._tm = time_model
        self._lookup = registry_lookup  # dictionary.command_registry.lookup
        self._cpu_model = cpu_model or "Intel(R) Xeon(R) CPU E5-2670 v3 @ 2.30GHz"
        self._cores = cores or 2
        self._mem_mb = mem_mb or 2048

    def claims(self, raw: str) -> bool:
        return is_l1_line(raw)

    def handle(self, raw: str, session) -> L1Result:
        segments: List[str] = []
        handlers: List[str] = []
        paths: List[str] = []
        outputs: List[str] = []

        from dictionary.pure_commands import command_success
        end = 0
        last_ok = True
        for part in chain_parts(raw):
            start = raw.find(part, end)
            separator = raw[end:start].strip() if start >= 0 else ""
            end = start + len(part) if start >= 0 else end
            if (separator == "&&" and not last_ok) or (separator == "||" and last_ok):
                continue
            stages = pipeline_stages(part)
            if not stages:
                continue
            text, h0, p0 = self._produce(stages[0], session)
            segments.append(stages[0])
            handlers.append(h0)
            paths.extend(p0)
            for filt in stages[1:]:
                text = self._apply_filter(text, filt)
                segments.append(filt)
                handlers.append("l1")
            final = parse_command(stages[-1], getattr(session, "environment", None))
            source = "error" if text.startswith("-bash:") else h0
            last_ok = command_success(final, session, self._fakefs, source, text)
            outputs.append(text)

        combined = "\n".join(o for o in outputs if o != "")
        return L1Result(combined, segments, handlers, paths)

    # -- producers ----------------------------------------------------------

    def _produce(self, stage: str, session) -> Tuple[str, str, List[str]]:
        stage = self._expand_substitutions(stage, session)
        binary, args = _effective_binary(stage)
        paths: List[str] = []

        # sensitive file reads (incl. /proc)
        if binary in _FILE_READERS:
            sens = [a for a in args if _is_sensitive_arg(a)]
            if sens:
                target = sens[0]
                paths.append(target)
                return self._read_sensitive(binary, target, session), "l1", paths

        if binary == "uptime":
            return self._tm.uptime_string(), "l1", paths

        if binary in L1_BINARIES:
            out = self._dispatch_registry(stage, session)
            return (out if out is not None else self._not_found(binary)), "l1", paths

        # non-L1 segment inside an L1-claimed line: use the dictionary, never LLM
        out = self._dispatch_registry(stage, session)
        if out is not None:
            return out, "dictionary", paths
        return self._not_found(binary), "l1", paths

    def _dispatch_registry(self, stage: str, session) -> Optional[str]:
        parsed = parse_command(stage, getattr(session, "environment", None))
        if not parsed.binary:
            return ""
        handler = self._lookup(parsed.binary)
        if handler is None:
            return None
        try:
            return handler(self._fakefs, session, parsed)
        except Exception:
            return None

    def _read_sensitive(self, binary: str, path: str, session) -> str:
        user = getattr(session, "current_user", "root")
        if path.startswith("/proc/"):
            return self._proc_content(path)
        if path in ("/etc/shadow", "/etc/sudoers") and user != "root":
            return f"{binary}: {path}: Permission denied"
        entry = self._fakefs._raw.get("filesystem", {}).get(path)
        if entry and entry.get("type") == "file":
            return (entry.get("content") or "").rstrip("\n")
        return f"{binary}: {path}: No such file or directory"

    def _proc_content(self, path: str) -> str:
        info = self._fakefs.get_system_info()
        raw = self._fakefs._raw
        if path == "/proc/version":
            return (f"Linux version {info['kernel']} (build@{info['hostname']}) "
                    f"(gcc 11.4.0) #1 SMP")
        if path == "/proc/uptime":
            up = self._tm.uptime_seconds()
            return f"{up}.00 {int(up * 0.9)}.00"
        if path == "/proc/cpuinfo":
            lines = []
            for n in range(self._cores):
                lines += [f"processor\t: {n}", "vendor_id\t: GenuineIntel",
                          f"model name\t: {self._cpu_model}",
                          "cpu MHz\t\t: 2300.000", ""]
            return "\n".join(lines).rstrip()
        if path == "/proc/meminfo":
            total_kb = raw.get("memory", {}).get("total_mb", self._mem_mb) * 1024
            free_kb = raw.get("memory", {}).get("free_mb", 256) * 1024
            return (f"MemTotal:       {total_kb} kB\nMemFree:        {free_kb} kB\n"
                    f"MemAvailable:   {free_kb} kB")
        return f"cat: {path}: No such file or directory"

    # -- substitution + filters --------------------------------------------

    def _expand_substitutions(self, stage: str, session, depth: int = 0) -> str:
        if depth > 3:
            return stage

        def repl(m):
            inner = (m.group(1) or m.group(2) or "").strip()
            if not inner:
                return ""
            out, _h, _p = self._produce(inner, session)
            return out.replace("\n", " ").strip()

        return _SUBST_RE.sub(repl, stage)

    def _apply_filter(self, text: str, stage: str) -> str:
        binary, args = _effective_binary(stage)
        lines = text.split("\n") if text else []
        if binary in {"cut", "tr", "rev"}:
            from dictionary.pure_commands import transform_stream
            return transform_stream(binary, args, text)
        if binary == "head":
            n = _num_arg(args, 10)
            return "\n".join(lines[:n])
        if binary == "tail":
            n = _num_arg(args, 10)
            return "\n".join(lines[-n:])
        if binary == "grep":
            pats = [a for a in args if not a.startswith("-")]
            pat = pats[0] if pats else ""
            return "\n".join(l for l in lines if pat in l)
        if binary == "wc":
            if "-l" in args:
                return str(len(lines))
            words = sum(len(l.split()) for l in lines)
            chars = len(text)
            return f"{len(lines)} {words} {chars}"
        if binary in ("cut", "awk", "sort", "uniq"):
            if binary == "sort":
                return "\n".join(sorted(lines))
            if binary == "uniq":
                out = []
                for l in lines:
                    if not out or out[-1] != l:
                        out.append(l)
                return "\n".join(out)
            # cut/awk: best-effort field 1
            return "\n".join(l.split()[0] if l.split() else "" for l in lines)
        # unsupported filter in an L1 line → realistic deterministic error
        return f"{binary}: command not found"

    @staticmethod
    def _not_found(binary: str) -> str:
        return f"-bash: {binary}: command not found"


def _num_arg(args: List[str], default: int) -> int:
    for i, a in enumerate(args):
        if a.startswith("-") and a[1:].isdigit():
            return int(a[1:])
        if a in ("-n", "-c") and i + 1 < len(args) and args[i + 1].isdigit():
            return int(args[i + 1])
        if a.isdigit():
            return int(a)
    return default
