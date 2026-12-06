#!/usr/bin/env python3
"""ATT&CK rule coverage report (P6 part 1): which rules fire on a command list."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from honeypot.attack import AttackMapper

_DEFAULT = PROJECT_ROOT / "eval" / "corpora" / "prewarm_commands.txt"


def _commands(path):
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        out.append(line.split("\t", 1)[0].strip())
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--commands", default=str(_DEFAULT))
    args = ap.parse_args(argv)
    m = AttackMapper()
    cov = m.coverage(_commands(args.commands))
    print(f"rules: {cov['rules_total']}  techniques: {cov['techniques_total']}")
    print(f"techniques covered by table: {', '.join(m.technique_ids())}")
    print("\nrules that fired on the command list:")
    for rid, n in sorted(cov["fired"].items(), key=lambda kv: -kv[1]):
        print(f"  {rid:<26} x{n}")
    if cov["never_fired"]:
        print("\nrules not exercised by this list: " + ", ".join(cov["never_fired"]))
    print(f"\ntechniques seen: {', '.join(cov['techniques_seen'])}")
    print(f"unmatched commands: {len(cov['unmatched_commands'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
