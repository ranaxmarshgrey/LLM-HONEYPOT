"""Command router classification (P5).

Single source of truth for "which layer would handle this command", used both by
the dispatcher and by the pre-warm dry-run (plan §3.7 routing order):

    L1  -> native/dict/FakeFS -> canonical cache -> per-IP memo -> L4 LLM

``route`` returns the first *handler kind* a command would hit, ignoring the
caches (which sit in front of L4): ``l1``, ``dict``, or ``l4``. Only ``l4``
commands are cache/memo/LLM candidates, so pre-warm targets exactly those.
"""
from __future__ import annotations

from dictionary.command_registry import lookup as _lookup
from honeypot.command_parser import parse_command
from honeypot.l1_identity import is_l1_line


def route(raw: str) -> str:
    """Return 'l1', 'dict', or 'l4' for a raw command line."""
    if is_l1_line(raw):
        return "l1"
    binary = parse_command(raw.strip()).binary
    if binary and _lookup(binary) is not None:
        return "dict"
    return "l4"


def is_l4_bound(raw: str) -> bool:
    return route(raw) == "l4"
