"""Command registry — maps command names to fast-path handlers (Sprint 3).

The registry covers all 40 Tier 1 + Tier 2 commands plus common aliases
(``ll`` → ``ls``, ``dir`` → ``ls``, etc.). The ``lookup()`` function is
the single entry point the Response Engine uses to decide fast-path vs
LLM-path.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Callable, Dict, List, Optional

from dictionary.command_handlers import (
    handle_apt,
    handle_bash,
    handle_cat,
    handle_cd,
    handle_chmod,
    handle_chown,
    handle_cp,
    handle_crontab,
    handle_curl,
    handle_date,
    handle_df,
    handle_du,
    handle_docker,
    handle_dpkg,
    handle_echo,
    handle_env,
    handle_export,
    handle_getent,
    handle_file,
    handle_find,
    handle_free,
    handle_grep,
    handle_groups,
    handle_head,
    handle_history,
    handle_hostname,
    handle_id,
    handle_ifconfig,
    handle_ip,
    handle_last,
    handle_less,
    handle_ls,
    handle_mkdir,
    handle_mv,
    handle_nc,
    handle_netstat,
    handle_nmap,
    handle_passwd,
    handle_printenv,
    handle_ps,
    handle_pwd,
    handle_python,
    handle_rm,
    handle_scp,
    handle_service,
    handle_ss,
    handle_ssh,
    handle_stat,
    handle_su,
    handle_sudo,
    handle_systemctl,
    handle_tail,
    handle_top,
    handle_type,
    handle_touch,
    handle_uname,
    handle_uptime,
    handle_w,
    handle_wget,
    handle_which,
    handle_whoami,
)

from dictionary.pure_commands import (
    ARGUMENT_UTILITIES, STREAM_COMMANDS, handle_argument_utility,
    handle_empty, handle_stream_utility, handle_yes,
)

if TYPE_CHECKING:
    from honeypot.command_parser import ParsedCommand
    from honeypot.fakefs import FakeFS
    from dictionary.command_handlers import SessionProtocol

HandlerFunc = Callable[["FakeFS", "SessionProtocol", "ParsedCommand"], str]

COMMAND_HANDLERS: Dict[str, HandlerFunc] = {
    # Tier 1 — 20 core commands
    "ls": handle_ls,
    "pwd": handle_pwd,
    "whoami": handle_whoami,
    "id": handle_id,
    "uname": handle_uname,
    "hostname": handle_hostname,
    "cat": handle_cat,
    "echo": handle_echo,
    "ps": handle_ps,
    "netstat": handle_netstat,
    "ifconfig": handle_ifconfig,
    "ip": handle_ip,
    "history": handle_history,
    "env": handle_env,
    "printenv": handle_printenv,
    "cd": handle_cd,
    "date": handle_date,
    "uptime": handle_uptime,
    "df": handle_df,
    "du": handle_du,
    "free": handle_free,
    "top": handle_top,

    # Tier 2 — 20 additional commands
    "find": handle_find,
    "grep": handle_grep,
    "which": handle_which,
    "w": handle_w,
    "last": handle_last,
    "groups": handle_groups,
    "getent": handle_getent,
    "sudo": handle_sudo,
    "su": handle_su,
    "ssh": handle_ssh,
    "wget": handle_wget,
    "curl": handle_curl,
    "chmod": handle_chmod,
    "chown": handle_chown,
    "mkdir": handle_mkdir,
    "touch": handle_touch,
    "rm": handle_rm,
    "cp": handle_cp,
    "mv": handle_mv,
    "head": handle_head,
    "tail": handle_tail,

    # Tier 3 — attack tools & system commands
    "nmap": handle_nmap,
    "nc": handle_nc,
    "netcat": handle_nc,
    "bash": handle_bash,
    "sh": handle_bash,
    "python": handle_python,
    "python3": handle_python,
    "scp": handle_scp,
    "passwd": handle_passwd,
    "less": handle_less,
    "more": handle_less,
    "file": handle_file,
    "stat": handle_stat,
    "systemctl": handle_systemctl,
    "service": handle_service,
    "apt": handle_apt,
    "apt-get": handle_apt,
    "docker": handle_docker,
    "dpkg": handle_dpkg,
    "crontab": handle_crontab,
    "ss": handle_ss,

    **dict.fromkeys(ARGUMENT_UTILITIES, handle_argument_utility),
    **dict.fromkeys(sorted(STREAM_COMMANDS - {"head", "tail"}), handle_stream_utility),
    **dict.fromkeys(("true", "false", "test", "[", "sleep"), handle_empty),
    "yes": handle_yes,

    # Aliases
    "ll": handle_ls,
    "dir": handle_ls,
    "export": handle_export,
    "set": handle_env,
    "type": handle_type,
    "command": handle_which,
}


def lookup(binary: str) -> Optional[HandlerFunc]:
    """Return the handler for a command binary, or None for LLM path.

    Args:
        binary: The command name (e.g. ``"ls"``, ``"cat"``).

    Returns:
        The handler callable if the command is in the fast-path registry,
        otherwise ``None`` (indicating the Response Engine should use the
        LLM slow path).
    """
    return COMMAND_HANDLERS.get(binary)


def is_fast_path(binary: str) -> bool:
    """Check whether a command has a fast-path handler."""
    return binary in COMMAND_HANDLERS


def list_commands() -> List[str]:
    """Return all registered command names (including aliases)."""
    return sorted(COMMAND_HANDLERS.keys())
