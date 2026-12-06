#!/usr/bin/env python3
"""Persona generation statistics (P3, option-B measurement).

Runs the generator N times per server type and emits a CSV of:
  - first-pass pass/fail (did the bundle validate before any repair/fallback?)
  - the failing rule classes on the first pass
  - repair rounds used
  - whether template fallback was used

Usage:
    python scripts/persona_gen_stats.py --runs 5 [--flavour none|finance] \\
        [--no-llm] [--out stats.csv]

With no API key (or --no-llm) this runs template-only: first pass always passes
and fallback is always used. Run with a real key for meaningful repair/fallback
numbers.
"""
from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

try:
    from dotenv import load_dotenv
    load_dotenv(PROJECT_ROOT / ".env")
except Exception:
    pass

from persona.generator import GenInput, default_llm, generate_bundle

TYPES = ["web_server", "db_server", "dev_workstation", "file_server"]
FIELDS = ["server_type", "flavour", "seed", "first_pass_ok",
          "first_pass_fail_classes", "repair_rounds", "fallback_used"]


def run(runs: int, flavour: str, use_llm: bool, out) -> None:
    llm = default_llm() if use_llm else None
    writer = csv.DictWriter(out, fieldnames=FIELDS)
    writer.writeheader()

    rows = []
    for server_type in TYPES:
        eff_flavour = flavour
        if flavour == "finance" and server_type in ("dev_workstation", "file_server"):
            eff_flavour = "none"  # finance not allowed here
        for i in range(runs):
            seed = 1000 + i
            bundle = generate_bundle(
                GenInput(server_type, seed=seed, flavour=eff_flavour, org="Acme Corp"),
                llm=llm,
            )
            p = bundle.provenance
            first_pass = p.repair_errors[0] if p.repair_errors else []
            # first-pass failing rule classes
            classes = sorted({e.split("/")[0] for e in first_pass})
            row = {
                "server_type": server_type,
                "flavour": eff_flavour,
                "seed": seed,
                "first_pass_ok": not first_pass,
                "first_pass_fail_classes": "|".join(classes),
                "repair_rounds": p.repair_rounds,
                "fallback_used": p.fallback_used,
            }
            rows.append(row)
            writer.writerow(row)

    # summary as CSV comment lines (ignored by most parsers)
    total = len(rows)
    first_ok = sum(1 for r in rows if r["first_pass_ok"])
    fell_back = sum(1 for r in rows if r["fallback_used"])
    avg_rounds = sum(r["repair_rounds"] for r in rows) / total if total else 0
    out.write(f"# summary: runs={total} "
              f"first_pass_pass_rate={first_ok/total:.2%} "
              f"fallback_rate={fell_back/total:.2%} "
              f"avg_repair_rounds={avg_rounds:.2f} "
              f"llm={'on' if llm else 'template-only'}\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="persona generation stats")
    ap.add_argument("--runs", type=int, default=5, help="runs per server type (default 5)")
    ap.add_argument("--flavour", default="none", choices=["none", "finance"])
    ap.add_argument("--no-llm", action="store_true", help="force template-only")
    ap.add_argument("--out", default=None, help="CSV output path (default: stdout)")
    args = ap.parse_args(argv)

    use_llm = not args.no_llm
    if args.out:
        with open(args.out, "w", newline="", encoding="utf-8") as fh:
            run(args.runs, args.flavour, use_llm, fh)
        print(f"wrote {args.out}")
    else:
        run(args.runs, args.flavour, use_llm, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
