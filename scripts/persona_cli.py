#!/usr/bin/env python3
"""Persona CLI (P3).

Invocation (the ``honeypot`` entry point maps to this script):

    honeypot persona generate --type web_server [--flavour finance] \\
        --org "Acme Corp" --seed 42 --out personas/generated/web.json

Equivalent to:

    python scripts/persona_cli.py persona generate --type web_server ...

Works with NO API key: it falls back to full code templates and records that in
the bundle's provenance (``generator_model: template``, ``fallback_used: true``).
Use --no-llm to force template-only even when a key is present.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

try:
    from dotenv import load_dotenv
    load_dotenv(PROJECT_ROOT / ".env")
except Exception:
    pass

from persona.generator import GenInput, default_llm, generate_bundle, write_bundle


def cmd_generate(args: argparse.Namespace) -> int:
    gi = GenInput(
        args.type,
        seed=args.seed,
        flavour=args.flavour,
        org=args.org,
        hostname_pattern=args.hostname_pattern,
        usernames=args.user,
    )
    llm = None if args.no_llm else default_llm()
    bundle = generate_bundle(gi, llm=llm)

    out = args.out or (PROJECT_ROOT / "personas" / "generated" /
                       f"{gi.server_type.value}"
                       f"{'_' + gi.flavour.value if gi.flavour.value != 'none' else ''}"
                       f"_seed{gi.seed}.json")
    path = write_bundle(bundle, out)

    p = bundle.provenance
    print(f"wrote {path}")
    print(f"  server_type={bundle.server_type.value} flavour={bundle.flavour.value} "
          f"hostname={bundle.identity.hostname}")
    print(f"  users={[u.name for u in bundle.users if u.uid >= 1000]} "
          f"files={len(bundle.files)} honeytokens={len(bundle.honeytokens)}")
    print(f"  generator_model={p.generator_model} repair_rounds={p.repair_rounds} "
          f"fallback_used={p.fallback_used}")
    print(f"  content_hash={bundle.content_hash[:16]}…")
    return 0


def cmd_reset_memo(args: argparse.Namespace) -> int:
    from honeypot.state_store import StateStore, runtime_state_db_path

    store = StateStore(runtime_state_db_path())
    try:
        print(f"Removed {store.memo_reset(args.ip)} memo entries")
    finally:
        store.close()
    return 0


def cmd_cache(args: argparse.Namespace) -> int:
    from honeypot.state_store import StateStore, runtime_state_db_path

    db = args.db or runtime_state_db_path()
    store = StateStore(db)
    try:
        if args.cache_action == "prewarm":
            from persona.generator import default_llm, load_bundle
            from honeypot.prewarm import prewarm
            bundle = load_bundle(args.bundle)
            llm = None if args.no_llm else default_llm()
            if llm is None:
                print("WARNING: no API key (or --no-llm); nothing to pre-warm "
                      "(L4 outputs need a live LLM).")
            stats = prewarm(bundle, store, llm, corpus_path=args.corpus)
            print(f"pre-warm ({db}) bundle={bundle.content_hash[:12]}:")
            for k, v in stats.items():
                print(f"  {k}: {v}")
        elif args.cache_action == "stats":
            bh = _bundle_hash(args.bundle) if args.bundle else None
            print(store.cache_stats(bh))
        elif args.cache_action == "clear":
            bh = _bundle_hash(args.bundle) if args.bundle else None
            print(f"cleared {store.cache_clear(bh)} canonical cache entries")
    finally:
        store.close()
    return 0


def _bundle_hash(path: str) -> str:
    from persona.generator import load_bundle
    return load_bundle(path).content_hash


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="honeypot", description="Honeypot tools")
    top = parser.add_subparsers(dest="group", required=True)

    persona = top.add_parser("persona", help="persona bundle tools")
    sub = persona.add_subparsers(dest="action", required=True)

    gen = sub.add_parser("generate", help="generate a persona bundle (G0-G6)")
    gen.add_argument("--type", required=True, dest="type",
                     choices=["web_server", "db_server", "dev_workstation", "file_server"])
    gen.add_argument("--flavour", default="none", choices=["none", "finance"])
    gen.add_argument("--org", default="example")
    gen.add_argument("--seed", type=int, required=True)
    gen.add_argument("--hostname-pattern", dest="hostname_pattern", default=None,
                     help="e.g. 'web-{n}' ; {n} and {seed} are substituted")
    gen.add_argument("--user", action="append", default=None,
                     help="human username (repeatable, up to 3)")
    gen.add_argument("--out", default=None, help="output persona.json path")
    gen.add_argument("--no-llm", action="store_true",
                     help="force template-only generation")
    gen.set_defaults(func=cmd_generate)
    state = top.add_parser("state", help="runtime state tools")
    state_commands = state.add_subparsers(dest="action", required=True)
    reset = state_commands.add_parser("reset-memo", help="clear validated L4 memo entries")
    scope = reset.add_mutually_exclusive_group(required=True)
    scope.add_argument("--ip", help="clear entries for this source IP")
    scope.add_argument("--all", action="store_true", help="clear entries for all source IPs")
    reset.set_defaults(func=cmd_reset_memo)

    # cache prewarm/stats/clear (P5)
    cache = top.add_parser("cache", help="canonical cache tools")
    cache_cmds = cache.add_subparsers(dest="cache_action", required=True)
    pw = cache_cmds.add_parser("prewarm", help="pre-warm the canonical cache from a corpus")
    pw.add_argument("--bundle", required=True, help="persona.json to pre-warm for")
    pw.add_argument("--corpus", default=None, help="corpus file (default eval/corpora/prewarm_commands.txt)")
    pw.add_argument("--db", default=None, help="state DB path (default: runtime state DB)")
    pw.add_argument("--no-llm", action="store_true")
    pw.set_defaults(func=cmd_cache)
    st = cache_cmds.add_parser("stats", help="canonical cache stats")
    st.add_argument("--bundle", default=None, help="limit to this bundle")
    st.add_argument("--db", default=None)
    st.set_defaults(func=cmd_cache)
    cl = cache_cmds.add_parser("clear", help="clear canonical cache")
    cl.add_argument("--bundle", default=None, help="limit to this bundle")
    cl.add_argument("--db", default=None)
    cl.set_defaults(func=cmd_cache)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
