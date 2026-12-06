"""Offline pre-warm of the canonical cache (P5, decision_log D5).

Dry-runs a command corpus through the router and, for the commands that would
reach L4, generates a validated output with the same L4 prompt + validator and
stores it in the deployment-wide canonical cache (bound to the bundle's
content_hash). Runs at setup, so LLM latency never shows at attack time.

Runtime LLM outputs are NEVER written here (they go to the per-IP memo); only
pre-warm writes the canonical cache.
"""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import List, Optional, Tuple

from dictionary.command_handlers import SimpleSession
from honeypot.l4_llm import L4Layer
from honeypot.router import route
from honeypot.session_overlay import SessionOverlay
from persona.bundle_adapter import fakefs_from_bundle

_DEFAULT_CORPUS = Path(__file__).resolve().parent.parent / "eval" / "corpora" / "prewarm_commands.txt"


def load_corpus(path: Optional[str] = None) -> List[Tuple[str, str]]:
    """Parse ``command<TAB>source`` lines (``#`` comments / blanks ignored)."""
    p = Path(path) if path else _DEFAULT_CORPUS
    out: List[Tuple[str, str]] = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if "\t" in line:
            cmd, src = line.split("\t", 1)
        else:
            cmd, src = line, "unspecified"
        out.append((cmd.strip(), src.strip()))
    return out


def dry_run(corpus: List[Tuple[str, str]]) -> dict:
    """Classify each corpus command without calling the LLM."""
    layers = {"l1": [], "dict": [], "l4": []}
    for cmd, _src in corpus:
        layers[route(cmd)].append(cmd)
    return layers


async def prewarm_async(bundle, store, llm, corpus_path: Optional[str] = None,
                        clock=None) -> dict:
    fakefs = fakefs_from_bundle(bundle)
    # base session: login home, empty overlay → canonical/base state only
    user = next((u for u in bundle.users if u.uid >= 1000), bundle.users[0])
    session = SimpleSession(current_directory=user.home, current_user=user.name,
                            environment={}, overlay=SessionOverlay(default_owner=user.name))
    l4 = L4Layer(fakefs, store, ip="__prewarm__", llm=llm, clock=clock,
                 bundle_hash=bundle.content_hash)

    corpus = load_corpus(corpus_path)
    stats = {"total": len(corpus), "l4_bound": 0, "prewarmed": 0,
             "rejected": 0, "skipped_non_l4": 0}
    for cmd, src in corpus:
        if route(cmd) != "l4":
            stats["skipped_non_l4"] += 1
            continue
        stats["l4_bound"] += 1
        out = await l4.generate_validated(cmd, session)
        if out is None:
            stats["rejected"] += 1
            continue
        store.cache_put(bundle.content_hash, l4.cache_key(cmd, session), out,
                        provenance={"source": src, "kind": "prewarm"})
        stats["prewarmed"] += 1
    return stats


def prewarm(bundle, store, llm, corpus_path: Optional[str] = None, clock=None) -> dict:
    return asyncio.run(prewarm_async(bundle, store, llm, corpus_path, clock))
