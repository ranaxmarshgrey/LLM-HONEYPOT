"""Persona bundle coherence validator (P2).

Implements the rule classes from
``docs/design/persona_redesign_research_and_plan.md`` §3.5. Each rule class is a
single function that returns a list of ``RuleError`` records; ``validate()`` runs
them in order. Every rule cites its source (SoK detection vectors, LLM-SSHH,
MDPI, MPI) in a comment, per decision_log_v1 risk mitigation
("who decided these rules?").

This is option B's measurement point: the structured errors are what the P3
generation pipeline will count (first-pass failure rate, failures by class).

Scope note (P2): this validates a bundle's coherence. It does not generate,
repair, or load anything at runtime.
"""
from __future__ import annotations

import re
import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Tuple

from pydantic import ValidationError

from persona.schema import FlavourCatalog, PersonaBundle, User

VALIDATOR_VERSION = "p3.1"


# ---------------------------------------------------------------------------
# Structured error record
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RuleError:
    """One validator finding. ``path`` locates it inside the bundle."""
    rule_class: str
    rule_id: str
    path: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Shared constants (each with its source)
# ---------------------------------------------------------------------------

# SoK detection vector "contents and posture mismatch": shells must be real.
# Set from Ubuntu's /etc/shells plus the standard non-login shells.
SAFE_SHELLS = {
    "/bin/sh", "/bin/bash", "/bin/dash", "/bin/zsh", "/usr/bin/zsh",
    "/usr/bin/fish", "/usr/sbin/nologin", "/sbin/nologin",
    "/bin/false", "/usr/bin/false",
}
_NONLOGIN_SHELLS = {"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"}

# Coreutils / shell builtins that need no package to be "installed"
# (history coherence, plan §3.5 "tools used are installed").
COREUTILS = {
    "ls", "cd", "pwd", "cat", "echo", "cp", "mv", "rm", "mkdir", "rmdir",
    "touch", "head", "tail", "less", "more", "chmod", "chown", "ln", "find",
    "grep", "awk", "sed", "sort", "uniq", "wc", "tar", "gzip", "gunzip",
    "df", "du", "free", "ps", "top", "kill", "whoami", "id", "uname",
    "hostname", "date", "uptime", "env", "export", "which", "cut", "tee",
    "mount", "umount", "history", "clear", "exit", "true", "false", "sleep",
}

# binary -> providing package (history coherence tool checks).
BINARY_PACKAGE_ALIASES = {
    "systemctl": "systemd", "journalctl": "systemd", "service": "systemd",
    "psql": "postgresql-client-14", "pg_dump": "postgresql-client-14",
    "docker": "docker-ce", "git": "git", "node": "nodejs", "npm": "nodejs",
    "smbclient": "samba", "rsync": "rsync", "nginx": "nginx", "sudo": "sudo",
}

# Secret-safety patterns (plan §3.5, MDPI "model-invented security content").
# Each (rule_id, compiled regex). A match is an error UNLESS the file is a
# registered honeytoken.
SECRET_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("secret_safety.aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("secret_safety.pem_private_key", re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----")),
    ("secret_safety.openai_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("secret_safety.github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("secret_safety.slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
]

# Giveaway scan (plan §3.5, MDPI anchored leak check). Phrases chosen to avoid
# false positives on ordinary content (bare "ai"/"llm" would be too noisy).
GIVEAWAY_TERMS = [
    "honeypot", "honey pot", "honeytrap", "cowrie", "fakefs",
    "as an ai", "i am an ai", "i'm an ai", "language model",
    "simulated environment", "this is a simulation", "you are simulating",
    "system prompt", "as a large language model",
]

# Cowrie default fingerprints (plan §3.5, MPI: attackers probe Cowrie defaults).
COWRIE_DEFAULT_USERS = {"phil", "richard"}
COWRIE_DEFAULT_HOSTNAMES = {"svr04", "nas-4", "nas"}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_human(user: User) -> bool:
    """A human (interactive) account vs a system account."""
    return user.shell not in _NONLOGIN_SHELLS


def _abs_tokens(line: str) -> List[str]:
    """Absolute-path-looking tokens in a command line."""
    return [t for t in line.split() if t.startswith("/")]


# Command wrappers whose *following* command is what actually runs; the history
# tool check must look past these (P3.1: "tools after sudo and in pipes").
_CMD_WRAPPERS = {
    "sudo", "nohup", "time", "command", "exec", "env", "nice", "ionice",
    "watch", "xargs", "then", "do", "&&", "||",
}
_SEGMENT_SPLIT_RE = re.compile(r"\|\||&&|[|;&]")


def _segment_binaries(line: str) -> List[str]:
    """The effective binary of every pipe/operator segment of a command line,
    skipping wrappers (sudo, env VAR=…, nohup, …)."""
    binaries: List[str] = []
    for seg in _SEGMENT_SPLIT_RE.split(line):
        toks = seg.split()
        i = 0
        while i < len(toks):
            t = toks[i]
            if t in _CMD_WRAPPERS:
                i += 1
                while i < len(toks) and toks[i].startswith("-"):  # sudo -u, -n, …
                    i += 1
                continue
            if "=" in t and not t.startswith("/"):  # env assignment VAR=val
                i += 1
                continue
            break
        if i < len(toks) and toks[i]:
            binaries.append(toks[i])
    return binaries


def _covered_by_files(path: str, file_paths: set[str]) -> bool:
    """True if ``path`` is a known file/dir or a prefix of one."""
    if path in file_paths:
        return True
    prefix = path.rstrip("/") + "/"
    return any(fp == path or fp.startswith(prefix) for fp in file_paths)


# ---------------------------------------------------------------------------
# Rule class 0 — schema (plan §3.5 "Schema")
# ---------------------------------------------------------------------------

def rule_schema(raw: Dict[str, Any]) -> Tuple[List[RuleError], Optional[PersonaBundle]]:
    """Required fields, types, enum values, and schema-level constraints.

    Source: plan §3.5 "Schema". Returns the parsed bundle on success so the
    other rules can run against a typed object.
    """
    try:
        bundle = PersonaBundle.model_validate(raw)
        return [], bundle
    except ValidationError as exc:
        errors: List[RuleError] = []
        for err in exc.errors():
            loc = ".".join(str(p) for p in err["loc"]) or "<root>"
            errors.append(RuleError(
                rule_class="schema",
                rule_id=f"schema.{err['type']}",
                path=loc,
                message=err["msg"],
            ))
        return errors, None


# ---------------------------------------------------------------------------
# Rule class 1 — referential integrity (plan §3.5; LLM-SSHH structural checks)
# ---------------------------------------------------------------------------

def rule_referential_integrity(b: PersonaBundle) -> List[RuleError]:
    """Every user has a home dir; every service has its config + a process;
    every cron script exists; every file owner exists.

    Source: plan §3.5 "Referential integrity" (LLM-SSHH structural checks,
    extended to the whole bundle).
    """
    errors: List[RuleError] = []
    user_names = {u.name for u in b.users}
    file_paths = set(b.files)
    dir_paths = {p for p, n in b.files.items() if n.kind.value == "dir"}
    proc_cmds = [p.cmdline for p in b.processes]

    # file owners must be real users
    for path, node in b.files.items():
        if node.owner not in user_names:
            errors.append(RuleError(
                "referential_integrity", "referential_integrity.file_owner",
                f"files.{path}", f"file owner '{node.owner}' is not a known user",
            ))

    # every user home must be a directory in the bundle
    for u in b.users:
        if u.home not in dir_paths:
            errors.append(RuleError(
                "referential_integrity", "referential_integrity.user_home",
                f"users.{u.name}", f"home '{u.home}' is not a directory in files",
            ))

    # every service: config files present, and a matching process entry
    for s in b.services:
        for cfg in s.config_paths:
            if cfg not in file_paths:
                errors.append(RuleError(
                    "referential_integrity", "referential_integrity.service_config",
                    f"services.{s.name}", f"config path '{cfg}' is missing from files",
                ))
        if not any(s.process_cmdline == pc or s.process_cmdline in pc for pc in proc_cmds):
            errors.append(RuleError(
                "referential_integrity", "referential_integrity.service_process",
                f"services.{s.name}",
                f"no process matches service cmdline '{s.process_cmdline}'",
            ))

    # every cron script path must exist
    for i, c in enumerate(b.cron):
        for tok in _abs_tokens(c.command):
            if not _covered_by_files(tok, file_paths):
                errors.append(RuleError(
                    "referential_integrity", "referential_integrity.cron_script",
                    f"cron[{i}]", f"cron command references missing path '{tok}'",
                ))
    return errors


# ---------------------------------------------------------------------------
# Rule class 2 — Linux plausibility (plan §3.5; SoK "contents/posture mismatch")
# ---------------------------------------------------------------------------

def rule_linux_plausibility(b: PersonaBundle) -> List[RuleError]:
    """UIDs ≥ 1000 for humans; known shells; no two services on one port;
    kernel fits the distro.

    Source: plan §3.5 "Linux plausibility" (SoK detection vector).
    """
    errors: List[RuleError] = []

    for u in b.users:
        if _is_human(u) and u.uid < 1000 and u.uid != 0:
            errors.append(RuleError(
                "linux_plausibility", "linux_plausibility.human_uid",
                f"users.{u.name}",
                f"interactive user has system uid {u.uid} (humans use uid ≥ 1000)",
            ))
        if u.shell not in SAFE_SHELLS:
            errors.append(RuleError(
                "linux_plausibility", "linux_plausibility.shell",
                f"users.{u.name}", f"shell '{u.shell}' is not in /etc/shells",
            ))

    # no two listening sockets on the same port
    seen_ports: Dict[int, str] = {}
    for i, lp in enumerate(b.network.listening):
        if lp.port in seen_ports:
            errors.append(RuleError(
                "linux_plausibility", "linux_plausibility.duplicate_port",
                f"network.listening[{i}]",
                f"port {lp.port} is already used by '{seen_ports[lp.port]}'",
            ))
        else:
            seen_ports[lp.port] = lp.service

    # no two services declaring the same explicit port
    svc_ports: Dict[int, str] = {}
    for s in b.services:
        if s.port is None:
            continue
        if s.port in svc_ports:
            errors.append(RuleError(
                "linux_plausibility", "linux_plausibility.duplicate_service_port",
                f"services.{s.name}",
                f"port {s.port} already used by service '{svc_ports[s.port]}'",
            ))
        else:
            svc_ports[s.port] = s.name

    # kernel must look right for the distro
    if b.identity.distro in ("ubuntu", "debian") and "generic" not in b.identity.kernel:
        errors.append(RuleError(
            "linux_plausibility", "linux_plausibility.kernel_distro",
            "identity.kernel",
            f"kernel '{b.identity.kernel}' is not a typical {b.identity.distro} kernel",
        ))
    return errors


# ---------------------------------------------------------------------------
# Rule class 3 — history coherence (plan §3.5; AdvancedShelLM Manager)
# ---------------------------------------------------------------------------

def rule_history_coherence(b: PersonaBundle) -> List[RuleError]:
    """Every path in a .bash_history exists (or is created earlier in the
    history); every tool used is installed.

    Source: plan §3.5 "History coherence" (AdvancedShelLM's Manager checks
    bash-history coherence).
    """
    errors: List[RuleError] = []
    file_paths = set(b.files)
    pkg_names = {p.name for p in b.packages}

    for path, node in b.files.items():
        if not path.endswith(".bash_history") or not node.content:
            continue
        created: set[str] = set()
        for lineno, raw_line in enumerate(node.content.splitlines(), 1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue

            # check the binary of EVERY segment (P3.1: after sudo and in pipes).
            created_this_line = False
            for binary in _segment_binaries(line):
                if binary in ("touch", "mkdir"):
                    created_this_line = True
                if binary in COREUTILS:
                    continue
                pkg = BINARY_PACKAGE_ALIASES.get(binary, binary)
                if pkg not in pkg_names:
                    errors.append(RuleError(
                        "history_coherence", "history_coherence.tool_installed",
                        f"files.{path}:{lineno}",
                        f"history uses '{binary}' but no installed package provides it",
                    ))

            if created_this_line:
                created.update(_abs_tokens(line))

            # referenced absolute paths must exist or be created earlier
            for tok in _abs_tokens(line):
                if tok in created or _covered_by_files(tok, file_paths):
                    continue
                errors.append(RuleError(
                    "history_coherence", "history_coherence.path_exists",
                    f"files.{path}:{lineno}",
                    f"history references '{tok}', which is not in files",
                ))
    return errors


# ---------------------------------------------------------------------------
# Rule class 4 — time ordering (plan §3.5; SoK "lived-in content")
# ---------------------------------------------------------------------------

def rule_time_ordering(b: PersonaBundle, now_epoch: int) -> List[RuleError]:
    """install ≤ last_boot ≤ now; file mtimes between install and now; mtimes
    spread out (not all the same second).

    Source: plan §3.5 "Time" (SoK: lack of "lived-in" content).
    """
    errors: List[RuleError] = []
    tm = b.time_model

    if tm.install_epoch > tm.last_boot_epoch:
        errors.append(RuleError(
            "time_ordering", "time_ordering.install_before_boot", "time_model",
            f"install_epoch {tm.install_epoch} is after last_boot_epoch {tm.last_boot_epoch}",
        ))
    if tm.last_boot_epoch > now_epoch:
        errors.append(RuleError(
            "time_ordering", "time_ordering.boot_in_future", "time_model.last_boot_epoch",
            f"last_boot_epoch {tm.last_boot_epoch} is in the future (now={now_epoch})",
        ))
    if tm.install_epoch > now_epoch:
        errors.append(RuleError(
            "time_ordering", "time_ordering.install_in_future", "time_model.install_epoch",
            f"install_epoch {tm.install_epoch} is in the future (now={now_epoch})",
        ))

    for u in b.users:
        if not (tm.install_epoch <= u.created_epoch <= now_epoch):
            errors.append(RuleError(
                "time_ordering", "time_ordering.user_created", f"users.{u.name}",
                f"created_epoch {u.created_epoch} is outside [install, now]",
            ))

    mtimes: List[int] = []
    for path, node in b.files.items():
        mtimes.append(node.mtime)
        if node.mtime > now_epoch:
            errors.append(RuleError(
                "time_ordering", "time_ordering.mtime_in_future", f"files.{path}",
                f"mtime {node.mtime} is in the future (now={now_epoch})",
            ))
        if node.mtime < tm.install_epoch:
            errors.append(RuleError(
                "time_ordering", "time_ordering.mtime_before_install", f"files.{path}",
                f"mtime {node.mtime} predates install_epoch {tm.install_epoch}",
            ))

    if len(mtimes) > 1 and len(set(mtimes)) == 1:
        errors.append(RuleError(
            "time_ordering", "time_ordering.no_spread", "files",
            "all file mtimes are identical (not a lived-in filesystem)",
        ))
    return errors


# ---------------------------------------------------------------------------
# Rule class 5 — secret safety (plan §3.5; MDPI model-invented secrets)
# ---------------------------------------------------------------------------

def rule_secret_safety(b: PersonaBundle) -> List[RuleError]:
    """No live-credential-looking strings unless they are registered honeytokens.

    Source: plan §3.5 "Secret safety" (MDPI: model-invented security content).
    """
    errors: List[RuleError] = []
    token_paths = {h.path for h in b.honeytokens}
    for path, node in b.files.items():
        if not node.content or path in token_paths:
            continue
        for rule_id, pattern in SECRET_PATTERNS:
            if pattern.search(node.content):
                errors.append(RuleError(
                    "secret_safety", rule_id, f"files.{path}",
                    f"content looks like a live credential ({rule_id.split('.')[-1]}) "
                    f"and '{path}' is not a registered honeytoken",
                ))
    return errors


# ---------------------------------------------------------------------------
# Rule class 6 — giveaway scan (plan §3.5; MDPI anchored leak check)
# ---------------------------------------------------------------------------

def rule_giveaway_scan(b: PersonaBundle) -> List[RuleError]:
    """No "honeypot"/"simulated"/"as an AI"/prompt-fragment strings anywhere.

    Source: plan §3.5 "Giveaway scan" (MDPI anchored leak check).
    """
    errors: List[RuleError] = []

    blobs: List[Tuple[str, str]] = []
    for path, node in b.files.items():
        if node.content:
            blobs.append((f"files.{path}", node.content))
    blobs.append(("identity.hostname", b.identity.hostname))
    blobs.append(("identity.fqdn", b.identity.fqdn))
    for i, p in enumerate(b.processes):
        blobs.append((f"processes[{i}].cmdline", p.cmdline))
    for s in b.services:
        blobs.append((f"services.{s.name}.process_cmdline", s.process_cmdline))

    for where, text in blobs:
        low = text.lower()
        for term in GIVEAWAY_TERMS:
            if term in low:
                errors.append(RuleError(
                    "giveaway_scan", "giveaway_scan.banned_term", where,
                    f"contains giveaway term '{term}'",
                ))
    return errors


# ---------------------------------------------------------------------------
# Rule class 8 — prose reference integrity (P3.1)
# ---------------------------------------------------------------------------
#
# LLM-written prose can mention paths, hosts, users, ports and services that do
# not exist in this bundle — a classic coherence giveaway (an attacker cats a
# note that references /opt/app and then finds it is not there). Every such
# reference in a prose file must resolve to a real entity in the bundle.

# Patterns are deliberately strict (they require a real command/marker context)
# so ordinary English prose does not trip them (e.g. the word "service", or a
# time like 5:30, must not be read as a service/port reference).
_ABS_PATH_RE = re.compile(r"/[A-Za-z0-9._][A-Za-z0-9._/-]*")
_HOME_USER_RE = re.compile(r"/home/([a-z_][a-z0-9_-]*)")
_PORT_RE = re.compile(r"\bport\s+(\d{2,5})\b", re.I)                 # only "port NNNN"
# ssh/scp <host> or user@host, host must look like a host (has a . or -)
_HOST_MARKER_RE = re.compile(r"(?:\bssh\s+|\bscp\s+|@)([a-z0-9]+(?:[.\-][a-z0-9]+)+)", re.I)
_SYSTEMCTL_RE = re.compile(r"\bsystemctl\s+(?:start|stop|status|restart|enable|disable)\s+([a-z0-9@._-]+)", re.I)
_SERVICE_CMD_RE = re.compile(r"\bservice\s+([a-z0-9@._-]+)\s+(?:start|stop|status|restart|reload)\b", re.I)


def _is_prose_path(path: str) -> bool:
    """Heuristic: a human-authored prose file (notes/README/etc.) under /home."""
    if not path.startswith("/home/"):
        return False
    if path.endswith(".bash_history"):
        return False  # checked by history_coherence instead
    return path.endswith(".md") or path.endswith(".txt")


def rule_prose_reference(b: PersonaBundle, prose_paths: Optional[set] = None) -> List[RuleError]:
    """Every path/host/user/port/service a prose file names must exist.

    Source: P3.1 (closes the "LLM prose invents entities" coherence gap, matrix
    O5). ``prose_paths`` overrides the heuristic (the generator passes the exact
    set of LLM-written files).
    """
    errors: List[RuleError] = []
    file_paths = set(b.files)
    user_names = {u.name for u in b.users}
    listen_ports = {lp.port for lp in b.network.listening}
    service_names = {s.name for s in b.services}
    host_ok = {b.identity.hostname.lower(), b.identity.fqdn.lower(), "localhost"}

    targets = prose_paths if prose_paths is not None else {p for p in b.files if _is_prose_path(p)}

    for path in targets:
        node = b.files.get(path)
        if node is None or not node.content:
            continue
        text = node.content
        loc = f"files.{path}"

        # absolute paths
        for raw in _ABS_PATH_RE.findall(text):
            tok = raw.rstrip(".,;:)]}'\"")
            if len(tok) <= 1:
                continue
            if not _covered_by_files(tok, file_paths):
                errors.append(RuleError(
                    "prose_reference", "prose_reference.path", loc,
                    f"prose references path '{tok}', which is not in the bundle",
                ))

        # /home/<user>
        for name in _HOME_USER_RE.findall(text):
            if name not in user_names:
                errors.append(RuleError(
                    "prose_reference", "prose_reference.user", loc,
                    f"prose references user '{name}', who does not exist",
                ))

        # ports
        for pstr in _PORT_RE.findall(text):
            port = int(pstr)
            if 1 <= port <= 65535 and port not in listen_ports:
                errors.append(RuleError(
                    "prose_reference", "prose_reference.port", loc,
                    f"prose references port {port}, which is not listening",
                ))

        # hostnames (only after ssh/scp/host/@ markers, to limit false positives)
        for host in _HOST_MARKER_RE.findall(text):
            h = host.rstrip(".").lower()
            if h not in host_ok:
                errors.append(RuleError(
                    "prose_reference", "prose_reference.hostname", loc,
                    f"prose references host '{host}', which is not this machine",
                ))

        # service names (only in systemctl/service COMMAND context)
        for svc in _SYSTEMCTL_RE.findall(text) + _SERVICE_CMD_RE.findall(text):
            name = svc.rstrip(".").removesuffix(".service")
            if name and name not in service_names:
                errors.append(RuleError(
                    "prose_reference", "prose_reference.service", loc,
                    f"prose references service '{svc}', which does not exist",
                ))
    return errors


# ---------------------------------------------------------------------------
# Rule class 7 — Cowrie defaults (plan §3.5; MPI Cowrie default probing)
# ---------------------------------------------------------------------------

def rule_cowrie_defaults(b: PersonaBundle) -> List[RuleError]:
    """No ``phil`` user, no default hostname ``svr04``, no Cowrie fingerprints.

    Source: plan §3.5 "Cowrie defaults" (MPI: attackers probe Cowrie's default
    user/hostname).
    """
    errors: List[RuleError] = []
    for u in b.users:
        if u.name in COWRIE_DEFAULT_USERS:
            errors.append(RuleError(
                "cowrie_defaults", "cowrie_defaults.default_user", f"users.{u.name}",
                f"'{u.name}' is a Cowrie default user",
            ))
    if b.identity.hostname in COWRIE_DEFAULT_HOSTNAMES:
        errors.append(RuleError(
            "cowrie_defaults", "cowrie_defaults.default_hostname", "identity.hostname",
            f"'{b.identity.hostname}' is a Cowrie default hostname",
        ))
    return errors


# ---------------------------------------------------------------------------
# Top-level entry points
# ---------------------------------------------------------------------------

def validate(raw: Dict[str, Any], now_epoch: Optional[int] = None,
             prose_paths: Optional[set] = None) -> List[RuleError]:
    """Validate a raw bundle dict through every rule class.

    Schema runs first; if it fails, its errors are returned alone (the other
    rules need a well-typed bundle). Otherwise the coherence rule classes run
    and their errors are concatenated.

    ``prose_paths`` is forwarded to ``rule_prose_reference``; when omitted that
    rule uses a heuristic (notes/README files under /home).
    """
    schema_errors, bundle = rule_schema(raw)
    if schema_errors or bundle is None:
        return schema_errors

    if now_epoch is None:
        now_epoch = int(time.time())

    errors: List[RuleError] = []
    errors += rule_referential_integrity(bundle)
    errors += rule_linux_plausibility(bundle)
    errors += rule_history_coherence(bundle)
    errors += rule_time_ordering(bundle, now_epoch)
    errors += rule_secret_safety(bundle)
    errors += rule_giveaway_scan(bundle)
    errors += rule_cowrie_defaults(bundle)
    errors += rule_prose_reference(bundle, prose_paths)
    return errors


def validate_flavour_catalog(raw: Dict[str, Any]) -> List[RuleError]:
    """Validate a flavour catalog spec.

    A flavour may carry content only; declaring structure (services, ports,
    packages, …) is an unknown key and is rejected (decision_log_v1 D4). This is
    the "a flavour that changes ports is rejected" check.
    """
    try:
        FlavourCatalog.model_validate(raw)
        return []
    except ValidationError as exc:
        errors: List[RuleError] = []
        for err in exc.errors():
            loc = ".".join(str(p) for p in err["loc"]) or "<root>"
            errors.append(RuleError(
                rule_class="flavour_structure",
                rule_id=f"flavour_structure.{err['type']}",
                path=loc,
                message=err["msg"],
            ))
        return errors
