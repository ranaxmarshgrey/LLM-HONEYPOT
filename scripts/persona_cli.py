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
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
